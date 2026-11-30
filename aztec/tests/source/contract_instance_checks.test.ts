import { type ContractArtifact } from '@aztec-labs/aztec.js/abi';
import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { Fr } from '@aztec-labs/aztec.js/fields';
import { PublicKeys } from '@aztec-labs/aztec.js/keys';
import { ContractInitializationStatus } from '@aztec-labs/aztec.js/wallet';
import {
    computeContractAddressFromInstance,
    SerializableContractInstance,
    type ContractInstance,
    type ContractInstanceWithAddress,
} from '@aztec-labs/stdlib/contract';
import { describe, expect, test, vi } from 'vitest';

import {
    assertClassIdsMatchExpected,
    assertContractInstanceReport,
    assertInstanceFieldsMatch,
    decodeInstanceHex,
    serializeContractInstanceReport,
    verifyPublishedContractInstance,
    type ContractInstanceReport,
} from '../../scripts/lib/contract_instance_checks.js';

vi.mock('@aztec-labs/stdlib/contract', async importOriginal => {
    const actual = await importOriginal<typeof import('@aztec-labs/stdlib/contract')>();
    const { AztecAddress: MockAztecAddress } = await import('@aztec-labs/aztec.js/addresses');
    const { Fr: MockFr } = await import('@aztec-labs/aztec.js/fields');
    return {
        ...actual,
        computeContractAddressFromInstance: vi.fn(async (instance: ContractInstance) =>
            MockAztecAddress.fromBigIntUnsafe(10_000n + instance.salt.toBigInt()),
        ),
        getContractClassFromArtifact: vi.fn(async (artifact: ContractArtifact & { artifactHash?: Fr }) => {
            const artifactHash = artifact.artifactHash ?? MockFr.ZERO;
            return {
                version: 1 as const,
                id: expectedClassIdForHash(artifactHash, MockFr),
                artifactHash,
                privateFunctions: [],
                packedBytecode: Buffer.alloc(0),
                privateFunctionsRoot: new MockFr(777n),
                publicBytecodeCommitment: new MockFr(888n),
            };
        }),
    };
});

describe('contract instance checks', () => {
    test('decodeInstanceHex validates serialized instance hex and rejects malformed input', async () => {
        const artifact = fakeArtifact(new Fr(101n));
        const instance = await instanceForArtifact(artifact);
        const hex = Buffer.from(instance.toBuffer()).toString('hex');

        const decoded = decodeInstanceHex(`0x${hex}`);
        expect(decoded.currentContractClassId.toString()).toBe(instance.currentContractClassId.toString());
        expect(decoded.originalContractClassId.toString()).toBe(instance.originalContractClassId.toString());

        expect(() => decodeInstanceHex('')).toThrow(/empty/);
        expect(() => decodeInstanceHex('abc')).toThrow(/even number/);
        expect(() => decodeInstanceHex('zz')).toThrow(/non-hex/);
        expect(() => decodeInstanceHex(`${hex}00`)).toThrow(/valid SerializableContractInstance/);
    });

    test('verifyPublishedContractInstance builds a compact report from mocked metadata', async () => {
        const artifact = fakeArtifact(new Fr(202n));
        const instance = await instanceForArtifact(artifact);
        const address = await computeContractAddressFromInstance(instance);
        const channelInstanceHex = Buffer.from(instance.toBuffer()).toString('hex');
        const wallet = fakeWallet({
            instance: instance.withAddress(address),
            initializationStatus: ContractInitializationStatus.INITIALIZED,
            isContractPublished: true,
            isContractUpdated: false,
            isContractClassPubliclyRegistered: true,
        });

        const report = await verifyPublishedContractInstance({
            address,
            artifact,
            channelInstanceHex,
            wallet,
        });

        expect(report.address).toBe(address.toString());
        expect(report.supplied.computedAddressMatches).toBe(true);
        expect(report.published.fieldMismatches).toEqual([]);
        expect(report.initialized).toBe(true);
        expect(report.updated).toBe(false);
        expect(() => assertContractInstanceReport(report, { requireInitialized: true })).not.toThrow();
        expect(() => JSON.stringify(serializeContractInstanceReport(report))).not.toThrow();
    });

    test('pure assertions reject class id drift', async () => {
        const artifact = fakeArtifact(new Fr(303n));
        const expectedClassId = expectedClassIdForArtifact(artifact);
        const wrong = new Fr(404n).toString();
        const report = baseReport({
            expectedClassId: expectedClassId.toString(),
            supplied: {
                present: true,
                currentContractClassId: wrong,
                originalContractClassId: expectedClassId.toString(),
                computedAddressMatches: true,
            },
        });

        expect(() => assertClassIdsMatchExpected(report)).toThrow(/supplied currentContractClassId mismatch/);
        expect(() => assertContractInstanceReport(report, {
            requireClassPubliclyRegistered: false,
            requirePublishedInstance: false,
            requireNotUpdated: false,
        })).toThrow(/supplied currentContractClassId mismatch/);
    });

    test('published instance field mismatches are reported and asserted without a sandbox', async () => {
        const artifact = fakeArtifact(new Fr(505n));
        const instance = await instanceForArtifact(artifact);
        const address = await computeContractAddressFromInstance(instance);
        const published = new SerializableContractInstance({
            ...instance,
            salt: new Fr(instance.salt.toBigInt() + 1n),
        } as ContractInstance).withAddress(address);

        const report = await verifyPublishedContractInstance({
            address,
            artifact,
            suppliedInstance: instance,
            publishedInstance: published,
            contractMetadata: {
                instance: instance.withAddress(address),
                initializationStatus: ContractInitializationStatus.INITIALIZED,
                isContractPublished: true,
                isContractUpdated: false,
            },
            contractClassMetadata: {
                isArtifactRegistered: true,
                isContractClassPubliclyRegistered: true,
            },
        });

        expect(report.published.fieldMismatches.map(m => m.field)).toEqual(['salt']);
        expect(() => assertInstanceFieldsMatch(report)).toThrow(/published instance mismatch/);
        expect(() => assertContractInstanceReport(report, { requireInitialized: true })).toThrow(/salt/);
    });

    test('pure report assertions enforce initialization, publication, and update flags', () => {
        const report = baseReport({
            classPubliclyRegistered: true,
            instancePublished: true,
            initializationStatus: ContractInitializationStatus.UNINITIALIZED,
            initialized: false,
            updated: true,
            updatedContractClassId: new Fr(909n).toString(),
        });

        expect(() => assertContractInstanceReport(report, { requireInitialized: true }))
            .toThrow(/not initialized/);
        expect(() => assertContractInstanceReport(report, { requireNotUpdated: true }))
            .toThrow(/update status is not clean/);
        expect(() => assertContractInstanceReport({
            ...report,
            instancePublished: false,
            updated: false,
        })).toThrow(/not published/);
    });
});

function fakeArtifact(artifactHash: Fr): ContractArtifact {
    return {
        artifactHash,
        functions: [],
    } as unknown as ContractArtifact;
}

async function instanceForArtifact(artifact: ContractArtifact): Promise<SerializableContractInstance> {
    const contractClassId = expectedClassIdForArtifact(artifact);
    return new SerializableContractInstance({
        version: 2,
        salt: new Fr(11n),
        deployer: AztecAddress.ZERO,
        currentContractClassId: contractClassId,
        originalContractClassId: contractClassId,
        initializationHash: Fr.ZERO,
        immutablesHash: Fr.ZERO,
        publicKeys: PublicKeys.default(),
    });
}

function expectedClassIdForArtifact(artifact: ContractArtifact): Fr {
    return expectedClassIdForHash((artifact as ContractArtifact & { artifactHash: Fr }).artifactHash, Fr);
}

function expectedClassIdForHash(hash: Fr, FrCtor: typeof Fr): Fr {
    return new FrCtor(hash.toBigInt() + 1n);
}

function fakeWallet(params: {
    instance: ContractInstanceWithAddress;
    initializationStatus: ContractInitializationStatus;
    isContractPublished: boolean;
    isContractUpdated: boolean;
    isContractClassPubliclyRegistered: boolean;
}) {
    return {
        getContractMetadata: async () => ({
            instance: params.instance,
            initializationStatus: params.initializationStatus,
            isContractPublished: params.isContractPublished,
            isContractUpdated: params.isContractUpdated,
        }),
        getContractClassMetadata: async () => ({
            isArtifactRegistered: true,
            isContractClassPubliclyRegistered: params.isContractClassPubliclyRegistered,
        }),
    };
}

function baseReport(overrides: Partial<ContractInstanceReport> = {}): ContractInstanceReport {
    const classId = new Fr(1n).toString();
    return {
        address: AztecAddress.fromBigIntUnsafe(7n).toString(),
        expectedClassId: classId,
        artifactHash: new Fr(2n).toString(),
        publicBytecodeCommitment: new Fr(3n).toString(),
        privateFunctionsRoot: new Fr(4n).toString(),
        supplied: {
            present: true,
            currentContractClassId: classId,
            originalContractClassId: classId,
            computedAddress: AztecAddress.fromBigIntUnsafe(7n).toString(),
            computedAddressMatches: true,
        },
        published: {
            present: true,
            currentContractClassId: classId,
            originalContractClassId: classId,
            fieldMismatches: [],
        },
        classPubliclyRegistered: true,
        instancePublished: true,
        initialized: true,
        initializationStatus: ContractInitializationStatus.INITIALIZED,
        updated: false,
        ...overrides,
    };
}
