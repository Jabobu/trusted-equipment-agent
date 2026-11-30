import { type ContractArtifact } from '@aztec-labs/aztec.js/abi';
import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { Fr } from '@aztec-labs/aztec.js/fields';
import {
    ContractInitializationStatus,
    type ContractClassMetadata,
    type ContractMetadata,
    type Wallet,
} from '@aztec-labs/aztec.js/wallet';
import {
    computeContractAddressFromInstance,
    getContractClassFromArtifact,
    SerializableContractInstance,
    type ContractInstance,
    type ContractInstanceWithAddress,
} from '@aztec-labs/stdlib/contract';
import { createHash } from 'node:crypto';

export interface ContractInstanceFieldMismatch {
    field: string;
    supplied: string;
    published: string;
}

export interface ContractInstanceReport {
    address: string;
    expectedClassId: string;
    artifactHash: string;
    publicBytecodeCommitment?: string;
    privateFunctionsRoot?: string;
    supplied: {
        present: boolean;
        currentContractClassId?: string;
        originalContractClassId?: string;
        initializationHash?: string;
        salt?: string;
        deployer?: string;
        publicKeysFingerprint?: string;
        computedAddress?: string;
        computedAddressMatches?: boolean;
    };
    published: {
        present: boolean;
        currentContractClassId?: string;
        originalContractClassId?: string;
        initializationHash?: string;
        salt?: string;
        deployer?: string;
        publicKeysFingerprint?: string;
        fieldMismatches: ContractInstanceFieldMismatch[];
    };
    classPubliclyRegistered?: boolean;
    artifactRegistered?: boolean;
    instancePublished?: boolean;
    initializationStatus?: string;
    initialized?: boolean;
    updated?: boolean;
    updatedContractClassId?: string;
}

export interface VerifyPublishedContractInstanceOptions {
    address: AztecAddress | string;
    artifact: ContractArtifact;
    channelInstanceHex?: string;
    suppliedInstance?: ContractInstance | SerializableContractInstance;
    wallet?: Pick<Wallet, 'getContractMetadata' | 'getContractClassMetadata'>;
    aztecNode?: {
        getContract(address: AztecAddress): Promise<ContractInstanceWithAddress | undefined>;
        getContractClass(classId: Fr): Promise<unknown | undefined>;
    };
    contractMetadata?: ContractMetadata;
    contractClassMetadata?: ContractClassMetadata;
    publishedInstance?: ContractInstanceWithAddress;
}

export interface RegisterAndVerifyPublishedContractInstanceOptions
    extends Omit<VerifyPublishedContractInstanceOptions, 'wallet' | 'contractMetadata' | 'contractClassMetadata'> {
    wallet: Pick<
        Wallet,
        'getContractMetadata' | 'getContractClassMetadata' | 'registerContract'
    >;
    secretKey?: Fr;
    assertions?: ContractInstanceAssertionOptions;
}

export interface ContractInstanceAssertionOptions {
    requireSuppliedInstance?: boolean;
    requireComputedAddressMatch?: boolean;
    requireExpectedClassIdMatch?: boolean;
    requireClassPubliclyRegistered?: boolean;
    requirePublishedInstance?: boolean;
    requirePublishedFieldMatch?: boolean;
    requireInitialized?: boolean;
    requireNotUpdated?: boolean;
}

export type SerializedContractInstanceReport = ReturnType<typeof serializeContractInstanceReport>;

export function decodeInstanceHex(channelInstanceHex: string): SerializableContractInstance {
    if (typeof channelInstanceHex !== 'string') {
        throw new Error('channel_instance_hex must be a string');
    }
    const hex = channelInstanceHex.trim().replace(/^0x/i, '');
    if (hex.length === 0) {
        throw new Error('channel_instance_hex is empty');
    }
    if (hex.length % 2 !== 0) {
        throw new Error('channel_instance_hex must contain an even number of hex characters');
    }
    if (!/^[0-9a-fA-F]+$/.test(hex)) {
        throw new Error('channel_instance_hex contains non-hex characters');
    }

    const bytes = Buffer.from(hex, 'hex');
    try {
        const instance = SerializableContractInstance.fromBuffer(bytes);
        const canonical = Buffer.from(instance.toBuffer());
        if (!canonical.equals(bytes)) {
            throw new Error('decoded bytes do not round-trip to a canonical contract instance');
        }
        return instance;
    } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        throw new Error(`channel_instance_hex is not a valid SerializableContractInstance: ${message}`);
    }
}

export async function verifyPublishedContractInstance(
    options: VerifyPublishedContractInstanceOptions,
): Promise<ContractInstanceReport> {
    const address = typeof options.address === 'string'
        ? AztecAddress.fromStringUnsafe(options.address)
        : options.address;
    const suppliedInstance = resolveSuppliedInstance(options);
    const contractClass = await getContractClassFromArtifact(options.artifact);
    const contractMetadata = options.contractMetadata ??
        (options.wallet ? await options.wallet.getContractMetadata(address) : undefined);
    const nodeClassMetadata = options.aztecNode
        ? await options.aztecNode.getContractClass(contractClass.id)
        : undefined;
    const contractClassMetadata = options.contractClassMetadata ??
        (options.wallet ? await options.wallet.getContractClassMetadata(contractClass.id) : undefined);
    const publishedInstance = options.publishedInstance ??
        (options.aztecNode ? await options.aztecNode.getContract(address) : undefined);

    const supplied = suppliedInstance
        ? await describeInstance(suppliedInstance, address)
        : { present: false as const };
    const published = publishedInstance
        ? await describePublishedInstance(publishedInstance, suppliedInstance)
        : { present: false as const, fieldMismatches: [] };
    const initializationStatus = contractMetadata?.initializationStatus;

    return {
        address: address.toString(),
        expectedClassId: frString(contractClass.id),
        artifactHash: frString(contractClass.artifactHash),
        publicBytecodeCommitment: frString(contractClass.publicBytecodeCommitment),
        privateFunctionsRoot: frString(contractClass.privateFunctionsRoot),
        supplied,
        published,
        classPubliclyRegistered: contractClassMetadata?.isContractClassPubliclyRegistered ??
            (nodeClassMetadata === undefined ? undefined : true),
        artifactRegistered: contractClassMetadata?.isArtifactRegistered,
        instancePublished: contractMetadata?.isContractPublished ?? publishedInstance !== undefined,
        initializationStatus,
        initialized: initializationStatus === undefined
            ? undefined
            : initializationStatus === ContractInitializationStatus.INITIALIZED,
        updated: contractMetadata?.isContractUpdated,
        updatedContractClassId: contractMetadata?.updatedContractClassId
            ? frString(contractMetadata.updatedContractClassId)
            : undefined,
    };
}

export async function registerAndVerifyPublishedContractInstance(
    options: RegisterAndVerifyPublishedContractInstanceOptions,
): Promise<{
    instance?: ContractInstanceWithAddress;
    report: ContractInstanceReport;
}> {
    const address = typeof options.address === 'string'
        ? AztecAddress.fromStringUnsafe(options.address)
        : options.address;
    const suppliedInstance = resolveSuppliedInstance(options);
    const suppliedWithAddress = suppliedInstance
        ? { ...suppliedInstance, address } as ContractInstanceWithAddress
        : undefined;
    const publishedInstance = options.publishedInstance ??
        (options.aztecNode ? await options.aztecNode.getContract(address) : undefined);
    const instanceForWallet = suppliedWithAddress ?? publishedInstance;

    if (instanceForWallet !== undefined) {
        await options.wallet.registerContract(instanceForWallet, options.artifact, options.secretKey);
    }

    const report = await verifyPublishedContractInstance({
        address,
        artifact: options.artifact,
        suppliedInstance,
        wallet: options.wallet,
        aztecNode: options.aztecNode,
        publishedInstance,
    });
    assertContractInstanceReport(report, options.assertions);
    return { instance: instanceForWallet, report };
}

export function assertInstanceFieldsMatch(report: ContractInstanceReport): void {
    if (report.published.fieldMismatches.length === 0) {
        return;
    }
    const fields = report.published.fieldMismatches.map(m => m.field).join(', ');
    throw new Error(`published instance mismatch for ${report.address}: ${fields}`);
}

export function assertClassIdsMatchExpected(report: ContractInstanceReport): void {
    for (const [label, instance] of [
        ['supplied', report.supplied],
        ['published', report.published],
    ] as const) {
        if (!instance.present) {
            continue;
        }
        requireEqual(
            instance.currentContractClassId,
            report.expectedClassId,
            `${label} currentContractClassId`,
        );
        requireEqual(
            instance.originalContractClassId,
            report.expectedClassId,
            `${label} originalContractClassId`,
        );
    }
}

export function assertContractInstanceReport(
    report: ContractInstanceReport,
    options: ContractInstanceAssertionOptions = {},
): void {
    const checks = {
        requireSuppliedInstance: true,
        requireComputedAddressMatch: true,
        requireExpectedClassIdMatch: true,
        requireClassPubliclyRegistered: true,
        requirePublishedInstance: true,
        requirePublishedFieldMatch: true,
        requireInitialized: false,
        requireNotUpdated: true,
        ...options,
    };

    if (checks.requireSuppliedInstance && !report.supplied.present) {
        throw new Error(`contract instance check failed for ${report.address}: supplied instance missing`);
    }
    if (checks.requireComputedAddressMatch && report.supplied.computedAddressMatches !== true) {
        throw new Error(
            `contract instance check failed for ${report.address}: computed address ` +
            `${report.supplied.computedAddress ?? 'missing'} does not match expected address`,
        );
    }
    if (checks.requireExpectedClassIdMatch) {
        assertClassIdsMatchExpected(report);
    }
    if (checks.requireClassPubliclyRegistered && report.classPubliclyRegistered !== true) {
        throw new Error(
            `contract class ${report.expectedClassId} is not publicly registered ` +
            `(status=${String(report.classPubliclyRegistered)})`,
        );
    }
    if (checks.requirePublishedInstance && report.instancePublished !== true) {
        throw new Error(`contract instance ${report.address} is not published`);
    }
    if (checks.requirePublishedFieldMatch && report.published.present && report.supplied.present) {
        assertInstanceFieldsMatch(report);
    }
    if (checks.requireInitialized && report.initialized !== true) {
        throw new Error(
            `contract instance ${report.address} is not initialized ` +
            `(status=${report.initializationStatus ?? 'unknown'})`,
        );
    }
    if (checks.requireNotUpdated && report.updated !== false) {
        throw new Error(
            `contract instance ${report.address} update status is not clean ` +
            `(updated=${String(report.updated)}, updatedClass=${report.updatedContractClassId ?? 'none'})`,
        );
    }
}

export function serializeContractInstanceReport(report: ContractInstanceReport) {
    return stripUndefined(report);
}

function resolveSuppliedInstance(
    options: VerifyPublishedContractInstanceOptions,
): ContractInstance | SerializableContractInstance | undefined {
    if (options.suppliedInstance && options.channelInstanceHex) {
        throw new Error('provide either suppliedInstance or channelInstanceHex, not both');
    }
    if (options.suppliedInstance) {
        return options.suppliedInstance;
    }
    if (options.channelInstanceHex) {
        return decodeInstanceHex(options.channelInstanceHex);
    }
    return undefined;
}

async function describeInstance(
    instance: ContractInstance | SerializableContractInstance,
    expectedAddress: AztecAddress,
): Promise<ContractInstanceReport['supplied']> {
    const computedAddress = await computeContractAddressFromInstance(instance);
    return {
        present: true,
        ...await instanceFields(instance),
        computedAddress: computedAddress.toString(),
        computedAddressMatches: sameString(computedAddress.toString(), expectedAddress.toString()),
    };
}

async function describePublishedInstance(
    published: ContractInstanceWithAddress,
    supplied?: ContractInstance | SerializableContractInstance,
): Promise<ContractInstanceReport['published']> {
    const fields = await instanceFields(published);
    return {
        present: true,
        ...fields,
        fieldMismatches: supplied ? await compareInstances(supplied, published) : [],
    };
}

async function compareInstances(
    supplied: ContractInstance | SerializableContractInstance,
    published: ContractInstance,
): Promise<ContractInstanceFieldMismatch[]> {
    const suppliedFields = await instanceFields(supplied);
    const publishedFields = await instanceFields(published);
    const mismatches: ContractInstanceFieldMismatch[] = [];
    for (const field of [
        'currentContractClassId',
        'originalContractClassId',
        'initializationHash',
        'salt',
        'deployer',
        'publicKeysFingerprint',
    ] as const) {
        const suppliedValue = suppliedFields[field];
        const publishedValue = publishedFields[field];
        if (!sameString(suppliedValue, publishedValue)) {
            mismatches.push({
                field,
                supplied: suppliedValue ?? 'missing',
                published: publishedValue ?? 'missing',
            });
        }
    }
    return mismatches;
}

async function instanceFields(instance: ContractInstance | SerializableContractInstance) {
    return {
        currentContractClassId: frString(instance.currentContractClassId),
        originalContractClassId: frString(instance.originalContractClassId),
        initializationHash: frString(instance.initializationHash),
        salt: frString(instance.salt),
        deployer: instance.deployer.toString(),
        publicKeysFingerprint: bufferFingerprint(instance.publicKeys.toBuffer()),
    };
}

function requireEqual(actual: string | undefined, expected: string, label: string): void {
    if (!sameString(actual, expected)) {
        throw new Error(`${label} mismatch: expected=${expected} actual=${actual ?? 'missing'}`);
    }
}

function frString(value: Fr): string {
    return value.toString();
}

function sameString(a: string | undefined, b: string | undefined): boolean {
    return a?.toLowerCase() === b?.toLowerCase();
}

function bufferFingerprint(value: Buffer): string {
    return `sha256:${createHash('sha256').update(value).digest('hex')}`;
}

function stripUndefined<T>(value: T): T {
    if (Array.isArray(value)) {
        return value.map(stripUndefined) as T;
    }
    if (value && typeof value === 'object') {
        return Object.fromEntries(
            Object.entries(value)
                .filter(([, child]) => child !== undefined)
                .map(([key, child]) => [key, stripUndefined(child)]),
        ) as T;
    }
    return value;
}
