import { NativeUltraHonkBackend as UltraHonkBackend } from './native_ultrahonk.js';
import { createNativeBarretenberg } from './proving_backend.js';
import { Fr } from '@aztec-labs/aztec.js/fields';
import { deflattenFields } from '@aztec-foundation/bb.js';
import { NativeNoir as Noir } from './native_witness.js';
import { createHash } from 'node:crypto';

import {
    type ProvingBackendLabel,
    provingBackendConfig,
    benchmarkRuntimeMetadata,
} from './proving_backend.js';
import {
    OFF_CLIENT_COSIG,
    OFF_CMD_DIGEST,
    OFF_JOB_ID,
    OFF_ORIGIN_HASH,
    OFF_RECEIPT_DOMAIN,
    OFF_SENSOR_DIGEST,
    RECEIPT_SIZE,
    RECEIPT_V2_DOMAIN,
    bytes32ToField,
    computeClientAuthorizationKeyCommitment,
    computeSessionReceiptKeyCommitment,
} from './utils.js';

export interface SettlementProofCoreParams {
    sequence: number;
    receiptBytes: Buffer;
    receipt0Bytes?: Buffer;
    originHashBytes?: Buffer;
    jetsonPubkeyX: Buffer;
    jetsonPubkeyY: Buffer;
    clientPubkeyX: Buffer;
    clientPubkeyY: Buffer;
    circuitJson: any;
    schemaVersion: string;
    circuitName: string;
    sourceCapture?: string;
    backendLabel: ProvingBackendLabel;
    threads: number;
    runtimeMetadata?: Record<string, unknown>;
}

export interface SettlementProofCoreResult {
    artifact: Record<string, unknown>;
    sequence: number;
    publicReceiptHash: string;
    dealId: string;
    backendLabel: ProvingBackendLabel;
    threads: number;
    readyMarker: string;
}

export async function runSettlementProofCore(
    params: SettlementProofCoreParams,
): Promise<SettlementProofCoreResult> {
    assertBytes(params.receiptBytes, RECEIPT_SIZE, 'receiptBytes');
    assertBytes(params.jetsonPubkeyX, 32, 'jetsonPubkeyX');
    assertBytes(params.jetsonPubkeyY, 32, 'jetsonPubkeyY');
    assertBytes(params.clientPubkeyX, 32, 'clientPubkeyX');
    assertBytes(params.clientPubkeyY, 32, 'clientPubkeyY');
    if (!Number.isInteger(params.sequence) || params.sequence < 1) {
        throw new Error(`invalid settlement sequence: ${params.sequence}`);
    }

    const originHash = resolveOriginHash(params);
    assertReceiptInputs(params, originHash);

    const keyInputs = {
        receipt_bytes: Array.from(params.receiptBytes),
        jetson_pubkey_x: Array.from(params.jetsonPubkeyX),
        jetson_pubkey_y: Array.from(params.jetsonPubkeyY),
        client_pubkey_x: Array.from(params.clientPubkeyX),
        client_pubkey_y: Array.from(params.clientPubkeyY),
    };
    const inputs = keyInputs;

    const noir = new Noir(params.circuitJson as any);
    const witnessStart = performance.now();
    const { witness } = await noir.execute(inputs);
    const witnessTimeMs = performance.now() - witnessStart;
    const proofBackend = provingBackendConfig(params.backendLabel, params.threads);
    const barretenbergAPI = await createNativeBarretenberg({
        threads: proofBackend.threads,
        backend: proofBackend.backend,
    });
    try {
        const backend = new UltraHonkBackend(params.circuitJson.bytecode, barretenbergAPI);
        const memBefore = process.memoryUsage();
        const provingStart = performance.now();
        const proofData = await backend.generateProof(witness, { verifierTarget: 'noir-recursive' });
        const provingTimeMs = performance.now() - provingStart;
        const memAfter = process.memoryUsage();
        const verifyStart = performance.now();
        const isValid = await backend.verifyProof(proofData, { verifierTarget: 'noir-recursive' });
        const verifyTimeMs = performance.now() - verifyStart;
        if (!isValid) {
            throw new Error('cosig proof failed local verification');
        }
        const recursive = await backend.generateRecursiveProofArtifacts(
            proofData.proof,
            proofData.publicInputs.length,
            { verifierTarget: 'noir-recursive' },
        );
        const proofAsFields = recursive.proofAsFields.length === 0
            ? deflattenFields(proofData.proof).map((f) => f.toString())
            : recursive.proofAsFields;

        const dealId = bytes32ToField(params.receiptBytes.subarray(OFF_JOB_ID, OFF_JOB_ID + 32));
        const expected = [
            bytes32ToField(sha256(params.receiptBytes)),
            dealId,
            new Fr(BigInt(params.sequence)),
            bytes32ToField(originHash),
            computeClientAuthorizationKeyCommitment(
                dealId,
                params.clientPubkeyX,
                params.clientPubkeyY,
            ),
            computeSessionReceiptKeyCommitment(
                dealId,
                params.jetsonPubkeyX,
                params.jetsonPubkeyY,
            ),
        ];
        for (let i = 0; i < expected.length; i++) {
            const actual = frFromAny(proofData.publicInputs[i]);
            if (actual.toBigInt() !== expected[i].toBigInt()) {
                throw new Error(`public input ${i} mismatch`);
            }
        }

        const artifact = {
            schema_version: params.schemaVersion,
            circuit: params.circuitName,
            ...(params.sourceCapture ? { source_capture: params.sourceCapture } : {}),
            vkAsFields: recursive.vkAsFields,
            vkHash: recursive.vkHash,
            proofAsFields,
            publicInputs: proofData.publicInputs.map((p: string) => p.toString()),
            metadata: {
                sequence: params.sequence,
                settlementMode: 'receipt-only',
                receiptHash: frHex(expected[0]),
                dealId: frHex(expected[1]),
                settledSequence: params.sequence.toString(),
                openChainAnchor: frHex(expected[3]),
                clientAuthorizationKeyCommitment: frHex(expected[4]),
                sessionReceiptKeyCommitment: frHex(expected[5]),
                originHashBytes: originHash.toString('hex'),
                commandDigestFromReceipt: params.receiptBytes
                    .subarray(OFF_CMD_DIGEST, OFF_CMD_DIGEST + 32)
                    .toString('hex'),
                sensorDigestFromReceipt: params.receiptBytes
                    .subarray(OFF_SENSOR_DIGEST, OFF_SENSOR_DIGEST + 32)
                    .toString('hex'),
                witnessTimeMs,
                provingTimeMs,
                verifyTimeMs,
                backend: proofBackend.backendLabel,
                threads: proofBackend.threads,
                memoryBeforeProveMb: Math.round(memBefore.rss / 1024 / 1024),
                memoryAfterProveMb: Math.round(memAfter.rss / 1024 / 1024),
                verificationSkipped: false,
                verificationMode: 'bb.verifyProof(noir-recursive)',
                runtime: { ...params.runtimeMetadata, nativeProving: benchmarkRuntimeMetadata() },
            },
        };

        return {
            artifact,
            sequence: params.sequence,
            publicReceiptHash: frHex(expected[0]),
            dealId: frHex(expected[1]),
            backendLabel: proofBackend.backendLabel,
            threads: proofBackend.threads,
            readyMarker: 'LIVE_RECEIPT_ONLY_COSIG_PROOF_READY',
        };
    } finally {
        await barretenbergAPI.destroy();
    }
}

function resolveOriginHash(params: SettlementProofCoreParams): Buffer {
    if (params.originHashBytes !== undefined) {
        assertBytes(params.originHashBytes, 32, 'originHashBytes');
        return Buffer.from(params.originHashBytes);
    }
    const receipt0 = requiredBuffer(params.receipt0Bytes, 'receipt0Bytes');
    assertBytes(receipt0, RECEIPT_SIZE, 'receipt0Bytes');
    return sha256(receipt0);
}

function assertReceiptInputs(params: SettlementProofCoreParams, originHash: Buffer) {
    if (!params.receiptBytes
        .subarray(OFF_RECEIPT_DOMAIN, OFF_RECEIPT_DOMAIN + 32)
        .equals(RECEIPT_V2_DOMAIN)) {
        throw new Error('settlement receipt is not receipt-v2');
    }
    if (!originHash.equals(params.receiptBytes.subarray(OFF_ORIGIN_HASH, OFF_ORIGIN_HASH + 32))) {
        throw new Error('receipt origin_hash does not match supplied origin');
    }
    if (params.receiptBytes
        .subarray(OFF_CLIENT_COSIG, OFF_CLIENT_COSIG + 64)
        .equals(Buffer.alloc(64))) {
        throw new Error('settlement receipt has zero client co-signature');
    }

}

function requiredBuffer(value: Buffer | undefined, name: string): Buffer {
    if (value === undefined) {
        throw new Error(`${name} is required`);
    }
    return value;
}

function assertBytes(value: Buffer, len: number, name: string) {
    if (value.length !== len) {
        throw new Error(`${name} must be ${len} bytes, got ${value.length}`);
    }
}

function sha256(data: Buffer | Uint8Array): Buffer {
    return createHash('sha256').update(data).digest();
}

function frFromAny(value: any): Fr {
    const text = value.toString();
    return text.startsWith('0x') ? Fr.fromString(text) : new Fr(BigInt(text));
}

function frHex(value: Fr): string {
    return `0x${value.toBigInt().toString(16).padStart(64, '0')}`;
}
