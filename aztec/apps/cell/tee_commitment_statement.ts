import { execFileSync } from 'node:child_process';

import {
    assertCellCommitmentFields,
    field32,
    parseCellCommitmentHelperResponse,
    sha256Bytes,
    verifyCellCommitmentStatementSignature,
    type CellCommitmentStatementArtifact,
    type CellCommitmentStatementFields,
} from '../../scripts/lib/cell_commitment_statement.js';
import {
    parseAndVerifyPlatformAttestationEvidence,
} from '../../scripts/lib/platform_attestation.js';

export interface TeeHelperInvocation {
    teeHelper: string;
    noSudo: boolean;
    sudoStdin: boolean;
}

export interface CapturedCellCommitmentStatement extends CellCommitmentStatementArtifact {
    receiptPublicKey: Buffer;
    attestationEvidence: Buffer;
    platformChallenge: Buffer;
}

export function readReceiptPublicKey(invocation: TeeHelperInvocation): Buffer {
    const publicKey = runTeeHelper(invocation, ['getpubkey']);
    if (publicKey.length !== 64) {
        throw new Error(`receipt public key must be 64 bytes, got ${publicKey.length}`);
    }
    return publicKey;
}

export function captureCellCommitmentStatement(
    invocation: TeeHelperInvocation,
    expected: Omit<CellCommitmentStatementFields, 'cellCommitment' | 'commitmentEpoch'>,
    receiptPublicKey: Buffer,
    platformChallengeForStatement: (statementHash: Buffer) => Buffer,
): CapturedCellCommitmentStatement {
    if (receiptPublicKey.length !== 64) {
        throw new Error('receiptPublicKey must be 64 bytes');
    }
    const receiptPublicKeyHash = sha256Bytes(receiptPublicKey);
    if (!receiptPublicKeyHash.equals(expected.receiptPublicKeyHash)) {
        throw new Error('expected receipt key hash does not match receipt public key');
    }

    const response = runTeeHelper(invocation, [
        'cellcommitment',
        expected.purpose,
        field32(expected.chainContext).toString('hex'),
        field32(expected.registryAddress).toString('hex'),
        field32(expected.registeredCellLeaf).toString('hex'),
        expected.challenge.toString('hex'),
        field32(expected.policyContext).toString('hex'),
    ]);
    const artifact = parseCellCommitmentHelperResponse(response);
    assertCellCommitmentFields(artifact.parsed, expected);
    verifyCellCommitmentStatementSignature(
        artifact.statement,
        artifact.signature,
        receiptPublicKey,
    );

    const platformChallenge = platformChallengeForStatement(artifact.parsed.statementHash);
    if (platformChallenge.length !== 32) {
        throw new Error('platform challenge must be 32 bytes');
    }
    const attestationEvidence = runTeeHelper(invocation, [
        'attest',
        expected.purpose,
        platformChallenge.toString('hex'),
    ]);
    parseAndVerifyPlatformAttestationEvidence(attestationEvidence, {
        purpose: expected.purpose,
        challenge: platformChallenge,
        receiptPublicKey,
    });

    return {
        ...artifact,
        receiptPublicKey: Buffer.from(receiptPublicKey),
        attestationEvidence,
        platformChallenge,
    };
}

function runTeeHelper(invocation: TeeHelperInvocation, helperArgs: string[]): Buffer {
    if (invocation.noSudo && invocation.sudoStdin) {
        throw new Error('noSudo and sudoStdin are mutually exclusive');
    }
    const command = invocation.noSudo ? invocation.teeHelper : 'sudo';
    const args = invocation.noSudo
        ? helperArgs
        : invocation.sudoStdin
            ? ['-S', '-p', '', invocation.teeHelper, ...helperArgs]
            : ['-n', invocation.teeHelper, ...helperArgs];
    const stdout = execFileSync(command, args, {
        encoding: 'utf-8',
        stdio: [invocation.sudoStdin ? 'inherit' : 'ignore', 'pipe', 'pipe'],
    }).trim();
    if (!/^[0-9a-fA-F]+$/.test(stdout) || stdout.length % 2 !== 0) {
        throw new Error(`tee_helper ${helperArgs[0]} returned non-hex output`);
    }
    return Buffer.from(stdout, 'hex');
}
