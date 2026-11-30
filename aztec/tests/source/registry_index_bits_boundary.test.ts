import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { Fr } from '@aztec-labs/aztec.js/fields';
import { afterAll, describe, expect, it } from 'vitest';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

import {
    registryMembershipArtifactFields,
} from '../../apps/client/distributed_client_authorize_open.js';
import {
    parseRegistryPath,
} from '../../apps/cell/live_accept_and_open_builder.js';
import { DeviceRegistryContract } from '../../registry_contract/artifacts/DeviceRegistry.js';
import {
    RegistryIndexer,
    buildRegistryRoot,
    deriveMapSlot,
} from '../../scripts/registry_indexer.js';
import {
    cleanup as cleanupBB,
    poseidon2Hash,
} from '../../scripts/lib/vk_whitelist_tree.js';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../../..');

class TwoLeafRegistryNode {
    readonly address = AztecAddress.fromBigIntUnsafe(0xB17n);
    readonly leaves: Fr[] = [];
    root = Fr.ZERO;

    async initialize(): Promise<void> {
        this.leaves.push(
            await poseidon2Hash([new Fr(1n), new Fr(2n)]),
            await poseidon2Hash([new Fr(3n), new Fr(4n)]),
        );
        this.root = await buildRegistryRoot(this.leaves);
    }

    async getBlockNumber(): Promise<number> {
        return 3;
    }

    async getPublicStorageAt(
        _block: unknown,
        contract: AztecAddress,
        slot: Fr,
    ): Promise<Fr> {
        if (!contract.equals(this.address)) throw new Error('unexpected Registry address');
        const storage = DeviceRegistryContract.storage;
        if (slot.equals(storage.registry_root.slot)) return this.root;
        if (slot.equals(storage.device_count.slot)) return new Fr(2n);
        for (let index = 0; index < this.leaves.length; index++) {
            const leafSlot = await deriveMapSlot(
                Number(storage.device_leaf.slot.toBigInt()),
                new Fr(BigInt(index)),
            );
            if (slot.equals(leafSlot)) return this.leaves[index];
        }
        return Fr.ZERO;
    }
}

function validateWithPython(artifactPath: string) {
    const repositoryPython = join(REPO_ROOT, '.venv/bin/python');
    const python = process.env.OPENING_TEST_PYTHON ??
        (existsSync(repositoryPython) ? repositoryPython : 'python3');
    return spawnSync(python, [
        '-c',
        [
            'import json,sys',
            'from protocol.opening.open_flow import _authorization_registry_path,_validate_registry_path',
            'artifact=json.load(open(sys.argv[1], encoding="utf-8"))',
            'path,bits=_authorization_registry_path(artifact)',
            '_validate_registry_path(path,bits)',
        ].join(';'),
        artifactPath,
    ], {
        cwd: REPO_ROOT,
        encoding: 'utf8',
    });
}

describe('Registry Merkle index-bit producer-to-consumer boundary', () => {
    afterAll(async () => {
        await cleanupBB();
    });

    it('serializes a real RegistryIndexer witness as booleans for both consumers', async () => {
        const node = new TwoLeafRegistryNode();
        await node.initialize();
        const tempDir = mkdtempSync(join(tmpdir(), 'registry-index-bits-'));
        try {
            const indexer = await RegistryIndexer.attach(node as any, node.address, {
                cachePath: join(tempDir, 'registry-cache.json'),
                verbose: false,
            });
            await indexer.syncOnce();
            const witness = await indexer.getMerkleProof(node.leaves[1]);
            expect(witness.indexBits).toEqual([
                true, false, false, false, false, false, false, false,
            ]);

            const artifact = registryMembershipArtifactFields(witness);
            expect(JSON.parse(artifact.registry_merkle_index_bits_json))
                .toEqual(witness.indexBits);
            expect(JSON.parse(artifact.registry_merkle_index_bits_json)
                .every((value: unknown) => typeof value === 'boolean')).toBe(true);

            const parsed = parseRegistryPath({}, artifact);
            expect(parsed.indexBits).toEqual(witness.indexBits);
            expect(parsed.path.map(value => value.toString()))
                .toEqual(witness.path.map(value => value.toString()));

            const artifactPath = join(tempDir, 'OpeningAuthorization.json');
            writeFileSync(artifactPath, `${JSON.stringify(artifact)}\n`);
            const python = validateWithPython(artifactPath);
            expect(python.status, python.stderr).toBe(0);
        } finally {
            rmSync(tempDir, { recursive: true, force: true });
        }
    });

    it('rejects numeric 0/1 directions at every production boundary', async () => {
        const path = Array.from({ length: 8 }, () => Fr.ZERO);
        const numericBits = [1, 0, 0, 0, 0, 0, 0, 0];
        expect(() => registryMembershipArtifactFields({
            path,
            indexBits: numericBits as unknown as boolean[],
        })).toThrow(/must be booleans/);

        const artifact = {
            registry_merkle_path_json: JSON.stringify(
                path.map(value => value.toBuffer().toString('hex')),
            ),
            registry_merkle_index_bits_json: JSON.stringify(numericBits),
        };
        expect(() => parseRegistryPath({}, artifact)).toThrow(/must be booleans/);

        const tempDir = mkdtempSync(join(tmpdir(), 'registry-index-bits-negative-'));
        try {
            const artifactPath = join(tempDir, 'OpeningAuthorization.json');
            writeFileSync(artifactPath, `${JSON.stringify(artifact)}\n`);
            const python = validateWithPython(artifactPath);
            expect(python.status).not.toBe(0);
            expect(python.stderr).toContain('Registry Merkle index bits must be booleans');
        } finally {
            rmSync(tempDir, { recursive: true, force: true });
        }
    });
});
