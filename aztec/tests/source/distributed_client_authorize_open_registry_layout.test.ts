import { readFileSync } from 'node:fs';

import { describe, expect, it } from 'vitest';

import { DeviceRegistryContract } from '../../registry_contract/artifacts/DeviceRegistry.js';
import { DEVICE_REGISTRY_STORAGE_SLOTS } from '../../scripts/registry_indexer.js';

const AUTHORIZATION_SOURCE = readFileSync(
    new URL('../../apps/client/distributed_client_authorize_open.ts', import.meta.url),
    'utf8',
);

describe('distributed client authorization Registry layout lineage', () => {
    it('constructs its membership witness through the generated-layout indexer', () => {
        const membershipStart = AUTHORIZATION_SOURCE.indexOf(
            'const indexer = await RegistryIndexer.attach',
        );
        const membershipEnd = AUTHORIZATION_SOURCE.indexOf(
            'const authorizationBytes = buildOpeningAuthorizationV1',
            membershipStart,
        );
        expect(membershipStart).toBeGreaterThan(-1);
        expect(membershipEnd).toBeGreaterThan(membershipStart);

        const membershipSource = AUTHORIZATION_SOURCE.slice(
            membershipStart,
            membershipEnd,
        );
        expect(membershipSource).toContain('await indexer.syncOnce()');
        expect(membershipSource).toContain(
            'await indexer.getMerkleProof(registeredCellLeaf)',
        );
        expect(AUTHORIZATION_SOURCE).toContain(
            'registryMembershipArtifactFields(merkleProof)',
        );
        expect(AUTHORIZATION_SOURCE).not.toContain('merkleProof.indices');
        expect(membershipSource).not.toContain('storageSlots');

        const generatedStorage = DeviceRegistryContract.storage;
        expect(DEVICE_REGISTRY_STORAGE_SLOTS).toEqual({
            deviceLeaf: Number(generatedStorage.device_leaf.slot.toBigInt()),
            registryRoot: Number(generatedStorage.registry_root.slot.toBigInt()),
            deviceCount: Number(generatedStorage.device_count.slot.toBigInt()),
        });
    });
});
