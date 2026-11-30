import { Fr } from '@aztec-labs/aztec.js/fields';
import {
    createHash,
    createPublicKey,
    sign,
    verify,
    type KeyObject,
} from 'node:crypto';

export const CELL_COMMITMENT_DOMAIN = Buffer.from('MFG_CELL_COMMITMENT_V2', 'ascii');
export const CELL_COMMITMENT_VERSION = 2;
export const CELL_COMMITMENT_BODY_SIZE = 240;
export const CELL_COMMITMENT_STATEMENT_SIZE = 266;
export const CELL_COMMITMENT_SIGNATURE_SIZE = 64;
export const CELL_COMMITMENT_HELPER_RESPONSE_SIZE = 330;

export const CELL_COMMITMENT_PURPOSE_REGISTRATION = 1;
export const CELL_COMMITMENT_PURPOSE_OPENING = 2;

export type CellCommitmentPurpose = 'registration' | 'opening';

const REGISTRATION_CHALLENGE_DOMAIN = Buffer.from('MFG_CELL_COMMIT_REG_V2', 'ascii');
const OPENING_CHALLENGE_DOMAIN = Buffer.from('MFG_CELL_COMMIT_OPEN_V2', 'ascii');
const CHAIN_CONTEXT_DOMAIN = Buffer.from('MFG_AZTEC_CHAIN_CONTEXT_V1', 'ascii');

const P256_ORDER = BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');
const P256_HALF_ORDER = P256_ORDER >> 1n;

const BODY_OFFSET_PURPOSE = 0;
const BODY_OFFSET_RESERVED = 1;
const BODY_OFFSET_CHAIN_CONTEXT = 8;
const BODY_OFFSET_REGISTRY_ADDRESS = 40;
const BODY_OFFSET_REGISTERED_CELL_LEAF = 72;
const BODY_OFFSET_CELL_COMMITMENT = 104;
const BODY_OFFSET_COMMITMENT_EPOCH = 136;
const BODY_OFFSET_CHALLENGE = 144;
const BODY_OFFSET_RECEIPT_KEY_HASH = 176;
const BODY_OFFSET_POLICY_CONTEXT = 208;
const STATEMENT_BODY_OFFSET = 26;

export interface CellCommitmentStatementFields {
    purpose: CellCommitmentPurpose;
    chainContext: Fr;
    registryAddress: Fr;
    registeredCellLeaf: Fr;
    cellCommitment: Fr;
    commitmentEpoch: bigint;
    challenge: Buffer;
    receiptPublicKeyHash: Buffer;
    policyContext: Fr;
}

export interface ParsedCellCommitmentStatement extends CellCommitmentStatementFields {
    statement: Buffer;
    statementHash: Buffer;
}

export interface CellCommitmentStatementArtifact {
    statement: Buffer;
    signature: Buffer;
    parsed: ParsedCellCommitmentStatement;
}

export function sha256Bytes(data: Buffer | Uint8Array): Buffer {
    return createHash('sha256').update(data).digest();
}

export function field32(value: Fr): Buffer {
    return Buffer.from(value.toBuffer());
}

export function canonicalFieldFromBuffer(value: Buffer, name: string): Fr {
    if (value.length !== 32) {
        throw new Error(`${name} must be 32 bytes`);
    }
    const field = Fr.fromBufferReduce(value);
    if (!field32(field).equals(value)) {
        throw new Error(`${name} is not a canonical BN254 field encoding`);
    }
    return field;
}

export function purposeCode(purpose: CellCommitmentPurpose): number {
    return purpose === 'registration'
        ? CELL_COMMITMENT_PURPOSE_REGISTRATION
        : CELL_COMMITMENT_PURPOSE_OPENING;
}

export function purposeName(code: number): CellCommitmentPurpose {
    if (code === CELL_COMMITMENT_PURPOSE_REGISTRATION) return 'registration';
    if (code === CELL_COMMITMENT_PURPOSE_OPENING) return 'opening';
    throw new Error(`unsupported commitment statement purpose: ${code}`);
}

export function buildCellCommitmentStatement(
    fields: CellCommitmentStatementFields,
): Buffer {
    if (fields.commitmentEpoch <= 0n || fields.commitmentEpoch > 0xffff_ffff_ffff_ffffn) {
        throw new Error('commitmentEpoch must be in 1..2^64-1');
    }
    assertBytes32(fields.challenge, 'challenge');
    assertBytes32(fields.receiptPublicKeyHash, 'receiptPublicKeyHash');

    const body = Buffer.alloc(CELL_COMMITMENT_BODY_SIZE, 0);
    body[BODY_OFFSET_PURPOSE] = purposeCode(fields.purpose);
    field32(fields.chainContext).copy(body, BODY_OFFSET_CHAIN_CONTEXT);
    field32(fields.registryAddress).copy(body, BODY_OFFSET_REGISTRY_ADDRESS);
    field32(fields.registeredCellLeaf).copy(body, BODY_OFFSET_REGISTERED_CELL_LEAF);
    field32(fields.cellCommitment).copy(body, BODY_OFFSET_CELL_COMMITMENT);
    body.writeBigUInt64BE(fields.commitmentEpoch, BODY_OFFSET_COMMITMENT_EPOCH);
    fields.challenge.copy(body, BODY_OFFSET_CHALLENGE);
    fields.receiptPublicKeyHash.copy(body, BODY_OFFSET_RECEIPT_KEY_HASH);
    field32(fields.policyContext).copy(body, BODY_OFFSET_POLICY_CONTEXT);

    const header = Buffer.alloc(4);
    header.writeUInt16BE(CELL_COMMITMENT_VERSION, 0);
    header.writeUInt16BE(CELL_COMMITMENT_BODY_SIZE, 2);
    const statement = Buffer.concat([CELL_COMMITMENT_DOMAIN, header, body]);
    if (statement.length !== CELL_COMMITMENT_STATEMENT_SIZE) {
        throw new Error(`commitment statement packing error: ${statement.length}`);
    }
    return statement;
}

export function parseCellCommitmentStatement(statementInput: Buffer): ParsedCellCommitmentStatement {
    const statement = Buffer.from(statementInput);
    if (statement.length !== CELL_COMMITMENT_STATEMENT_SIZE) {
        throw new Error(
            `commitment statement must be ${CELL_COMMITMENT_STATEMENT_SIZE} bytes`,
        );
    }
    if (!statement.subarray(0, CELL_COMMITMENT_DOMAIN.length).equals(CELL_COMMITMENT_DOMAIN)) {
        throw new Error('commitment statement domain mismatch');
    }
    if (statement.readUInt16BE(22) !== CELL_COMMITMENT_VERSION) {
        throw new Error('commitment statement version mismatch');
    }
    if (statement.readUInt16BE(24) !== CELL_COMMITMENT_BODY_SIZE) {
        throw new Error('commitment statement body length mismatch');
    }

    const body = statement.subarray(STATEMENT_BODY_OFFSET);
    for (let i = BODY_OFFSET_RESERVED; i < BODY_OFFSET_CHAIN_CONTEXT; i++) {
        if (body[i] !== 0) throw new Error('commitment statement reserved bytes must be zero');
    }
    const commitmentEpoch = body.readBigUInt64BE(BODY_OFFSET_COMMITMENT_EPOCH);
    if (commitmentEpoch === 0n) {
        throw new Error('commitment statement epoch must be nonzero');
    }

    return {
        purpose: purposeName(body[BODY_OFFSET_PURPOSE]),
        chainContext: canonicalFieldFromBuffer(
            body.subarray(BODY_OFFSET_CHAIN_CONTEXT, BODY_OFFSET_CHAIN_CONTEXT + 32),
            'chain_context',
        ),
        registryAddress: canonicalFieldFromBuffer(
            body.subarray(BODY_OFFSET_REGISTRY_ADDRESS, BODY_OFFSET_REGISTRY_ADDRESS + 32),
            'registry_address',
        ),
        registeredCellLeaf: canonicalFieldFromBuffer(
            body.subarray(BODY_OFFSET_REGISTERED_CELL_LEAF, BODY_OFFSET_REGISTERED_CELL_LEAF + 32),
            'registered_cell_leaf',
        ),
        cellCommitment: canonicalFieldFromBuffer(
            body.subarray(BODY_OFFSET_CELL_COMMITMENT, BODY_OFFSET_CELL_COMMITMENT + 32),
            'cell_commitment',
        ),
        commitmentEpoch,
        challenge: Buffer.from(body.subarray(BODY_OFFSET_CHALLENGE, BODY_OFFSET_CHALLENGE + 32)),
        receiptPublicKeyHash: Buffer.from(
            body.subarray(BODY_OFFSET_RECEIPT_KEY_HASH, BODY_OFFSET_RECEIPT_KEY_HASH + 32),
        ),
        policyContext: canonicalFieldFromBuffer(
            body.subarray(BODY_OFFSET_POLICY_CONTEXT, BODY_OFFSET_POLICY_CONTEXT + 32),
            'policy_context',
        ),
        statement,
        statementHash: sha256Bytes(statement),
    };
}

export function parseCellCommitmentHelperResponse(response: Buffer): CellCommitmentStatementArtifact {
    if (response.length !== CELL_COMMITMENT_HELPER_RESPONSE_SIZE) {
        throw new Error(
            `tee_helper commitment response must be ${CELL_COMMITMENT_HELPER_RESPONSE_SIZE} bytes`,
        );
    }
    const statement = Buffer.from(response.subarray(0, CELL_COMMITMENT_STATEMENT_SIZE));
    const signature = Buffer.from(response.subarray(CELL_COMMITMENT_STATEMENT_SIZE));
    return { statement, signature, parsed: parseCellCommitmentStatement(statement) };
}

export function signCellCommitmentStatement(
    statement: Buffer,
    privateKey: KeyObject,
): Buffer {
    parseCellCommitmentStatement(statement);
    const signature = Buffer.from(sign('sha256', statement, {
        key: privateKey,
        dsaEncoding: 'ieee-p1363',
    }));
    return normalizeP256LowS(signature);
}

export function verifyCellCommitmentStatementSignature(
    statement: Buffer,
    signature: Buffer,
    receiptPublicKey: Buffer,
): void {
    parseCellCommitmentStatement(statement);
    assertBytes64(signature, 'commitment statement signature');
    assertBytes64(receiptPublicKey, 'receipt public key');
    const s = BigInt(`0x${signature.subarray(32).toString('hex')}`);
    if (s === 0n || s > P256_HALF_ORDER) {
        throw new Error('commitment statement signature must use canonical low-s P-256');
    }
    const key = createPublicKey({
        key: {
            kty: 'EC',
            crv: 'P-256',
            x: receiptPublicKey.subarray(0, 32).toString('base64url'),
            y: receiptPublicKey.subarray(32).toString('base64url'),
        },
        format: 'jwk',
    });
    const valid = verify('sha256', statement, {
        key,
        dsaEncoding: 'ieee-p1363',
    }, signature);
    if (!valid) throw new Error('commitment statement signature verification failed');
}

export function computeRegistrationCommitmentChallenge(
    registrationContextHash: Buffer,
): Buffer {
    assertBytes32(registrationContextHash, 'registrationContextHash');
    return sha256Bytes(Buffer.concat([
        REGISTRATION_CHALLENGE_DOMAIN,
        registrationContextHash,
    ]));
}

export function computeOpeningCommitmentChallenge(
    openingRequestHash: Buffer,
    availabilityEpochSnapshot: Fr,
): Buffer {
    assertBytes32(openingRequestHash, 'openingRequestHash');
    return sha256Bytes(Buffer.concat([
        OPENING_CHALLENGE_DOMAIN,
        openingRequestHash,
        field32(availabilityEpochSnapshot),
    ]));
}

export function computeAztecChainContext(params: {
    l1ChainId: number | bigint;
    rollupVersion: number | bigint;
    rollupAddress: string;
}): Fr {
    const l1ChainId = BigInt(params.l1ChainId);
    const rollupVersion = BigInt(params.rollupVersion);
    if (l1ChainId < 0n || l1ChainId > 0xffff_ffff_ffff_ffffn) {
        throw new Error('l1ChainId must fit u64');
    }
    if (rollupVersion < 0n || rollupVersion > 0xffff_ffff_ffff_ffffn) {
        throw new Error('rollupVersion must fit u64');
    }
    const rollupHex = params.rollupAddress.replace(/^0x/, '');
    if (!/^[0-9a-fA-F]{40}$/.test(rollupHex)) {
        throw new Error('rollupAddress must be a 20-byte Ethereum address');
    }
    const numeric = Buffer.alloc(16);
    numeric.writeBigUInt64BE(l1ChainId, 0);
    numeric.writeBigUInt64BE(rollupVersion, 8);
    return Fr.fromBufferReduce(sha256Bytes(Buffer.concat([
        CHAIN_CONTEXT_DOMAIN,
        numeric,
        Buffer.from(rollupHex, 'hex'),
    ])));
}

export function assertCellCommitmentFields(
    actual: ParsedCellCommitmentStatement,
    expected: Omit<CellCommitmentStatementFields, 'cellCommitment' | 'commitmentEpoch'> & {
        cellCommitment?: Fr;
        commitmentEpoch?: bigint;
    },
): void {
    const checks: Array<[string, boolean]> = [
        ['purpose', actual.purpose === expected.purpose],
        ['chain_context', actual.chainContext.equals(expected.chainContext)],
        ['registry_address', actual.registryAddress.equals(expected.registryAddress)],
        ['registered_cell_leaf', actual.registeredCellLeaf.equals(expected.registeredCellLeaf)],
        ['challenge', actual.challenge.equals(expected.challenge)],
        ['receipt_public_key_hash', actual.receiptPublicKeyHash.equals(expected.receiptPublicKeyHash)],
        ['policy_context', actual.policyContext.equals(expected.policyContext)],
    ];
    if (expected.cellCommitment !== undefined) {
        checks.push(['cell_commitment', actual.cellCommitment.equals(expected.cellCommitment)]);
    }
    if (expected.commitmentEpoch !== undefined) {
        checks.push(['commitment_epoch', actual.commitmentEpoch === expected.commitmentEpoch]);
    }
    for (const [name, valid] of checks) {
        if (!valid) throw new Error(`commitment statement ${name} mismatch`);
    }
}

function normalizeP256LowS(signature: Buffer): Buffer {
    assertBytes64(signature, 'P-256 signature');
    const out = Buffer.from(signature);
    const s = BigInt(`0x${out.subarray(32).toString('hex')}`);
    const normalized = s > P256_HALF_ORDER ? P256_ORDER - s : s;
    Buffer.from(normalized.toString(16).padStart(64, '0'), 'hex').copy(out, 32);
    return out;
}

function assertBytes32(value: Buffer, name: string): void {
    if (value.length !== 32) throw new Error(`${name} must be 32 bytes`);
}

function assertBytes64(value: Buffer, name: string): void {
    if (value.length !== 64) throw new Error(`${name} must be 64 bytes`);
}
