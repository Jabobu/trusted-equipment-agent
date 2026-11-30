/** Capture the address-bound TA commitment statement and attestation for registration. */

import { Fr } from '@aztec-labs/aztec.js/fields';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { exit } from 'node:process';

import {
    buildRegistrationAttestationContextV1,
    registrationAttestationContextHash,
} from '../../scripts/lib/atomic_attestation_protocol.js';
import {
    computeRegistrationCommitmentChallenge,
    sha256Bytes,
} from '../../scripts/lib/cell_commitment_statement.js';
import { computeRegistrationPlatformChallenge } from '../../scripts/lib/platform_attestation.js';
import {
    captureCellCommitmentStatement,
    readReceiptPublicKey,
} from './tee_commitment_statement.js';

interface Args {
    context?: string;
    out: string;
    teeHelper: string;
    noSudo: boolean;
    sudoStdin: boolean;
}

function parseArgs(argv: string[]): Args {
    const args: Args = {
        out: 'data/registration_commitment_statement.json',
        teeHelper: '/opt/manufacturing-cell/bin/tee_helper',
        noSudo: false,
        sudoStdin: false,
    };
    for (let i = 0; i < argv.length; i++) {
        const arg = argv[i];
        if (arg === '--context' && argv[i + 1]) args.context = argv[++i];
        else if (arg === '--out' && argv[i + 1]) args.out = argv[++i];
        else if (arg === '--tee-helper' && argv[i + 1]) args.teeHelper = argv[++i];
        else if (arg === '--no-sudo') args.noSudo = true;
        else if (arg === '--sudo-stdin') args.sudoStdin = true;
        else if (arg === '--help' || arg === '-h') {
            console.log('Usage: scripts/run_tsx_aztec_runtime.sh apps/cell/capture_registration_commitment.ts --context PATH [--out PATH]');
            exit(0);
        } else throw new Error(`unknown or incomplete argument: ${arg}`);
    }
    if (!args.context) throw new Error('--context is required');
    if (args.noSudo && args.sudoStdin) throw new Error('--no-sudo and --sudo-stdin are exclusive');
    return args;
}

export async function main(argv = process.argv.slice(2)) {
    const args = parseArgs(argv);
    const context = JSON.parse(readFileSync(resolve(args.context!), 'utf-8'));
    if (context.schema_version !== 'cell_registration_context_v1') {
        throw new Error('registration context schema mismatch');
    }
    const chainContext = Fr.fromString(context.chain_context);
    const registryAddress = Fr.fromString(context.registry_address_field);
    const registeredCellLeaf = Fr.fromString(context.registered_cell_leaf);
    const registrationNullifier = Fr.fromString(context.registration_nullifier);
    const policyContext = Fr.fromString(context.admission_profile_commitment);
    const cellOperatorAddress = Fr.fromString(context.cell_operator_address_field);
    const authorityKeyHash = Fr.fromString(context.admission_authority_key_hash);
    const hardwareProfileId = Fr.fromString(context.hardware_profile_id);
    const firmwareProfileId = Fr.fromString(context.firmware_profile_id);
    const attestationProfileId = Fr.fromString(context.attestation_profile_id);
    const verificationPolicyId = Fr.fromString(context.verification_policy_id);
    const invocation = {
        teeHelper: args.teeHelper,
        noSudo: args.noSudo,
        sudoStdin: args.sudoStdin,
    };
    const receiptPublicKey = readReceiptPublicKey(invocation);
    const receiptPublicKeyHash = sha256Bytes(receiptPublicKey);
    const registrationContext = buildRegistrationAttestationContextV1({
        chainContext,
        registryAddress,
        registeredCellLeaf,
        registrationNullifier,
        cellOperatorAddress,
        authorityKeyHash,
        hardwareProfileId,
        firmwareProfileId,
        attestationProfileId,
        verificationPolicyId,
    });
    const contextHash = registrationAttestationContextHash(registrationContext);
    const challenge = computeRegistrationCommitmentChallenge(contextHash);
    const captured = captureCellCommitmentStatement(invocation, {
        purpose: 'registration',
        chainContext,
        registryAddress,
        registeredCellLeaf,
        challenge,
        receiptPublicKeyHash,
        policyContext,
    }, receiptPublicKey, statementHash => computeRegistrationPlatformChallenge(
        contextHash,
        statementHash,
    ));

    const output = {
        schema_version: 'cell_registration_commitment_artifact_v1',
        generated_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
        run_id: context.run_id,
        purpose: captured.parsed.purpose,
        statement_hex: captured.statement.toString('hex'),
        statement_hash: captured.parsed.statementHash.toString('hex'),
        signature_hex: captured.signature.toString('hex'),
        receipt_public_key_hex: receiptPublicKey.toString('hex'),
        receipt_public_key_hash: receiptPublicKeyHash.toString('hex'),
        registration_context_hex: registrationContext.toString('hex'),
        registration_context_hash: contextHash.toString('hex'),
        platform_challenge: captured.platformChallenge.toString('hex'),
        platform_attestation_evidence_hex: captured.attestationEvidence.toString('hex'),
        platform_attestation_evidence_hash: sha256Bytes(captured.attestationEvidence).toString('hex'),
        chain_context: captured.parsed.chainContext.toString(),
        registry_address: captured.parsed.registryAddress.toString(),
        registered_cell_leaf: captured.parsed.registeredCellLeaf.toString(),
        cell_commitment: captured.parsed.cellCommitment.toString(),
        commitment_epoch: captured.parsed.commitmentEpoch.toString(),
        challenge: challenge.toString('hex'),
        policy_context: captured.parsed.policyContext.toString(),
    };
    const outPath = resolve(args.out);
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, JSON.stringify(output, null, 2) + '\n');
    console.log('REGISTRATION_COMMITMENT_STATEMENT_READY');
    console.log(`PATH=${outPath}`);
    console.log(`CELL_COMMITMENT=${captured.parsed.cellCommitment}`);
    console.log(`COMMITMENT_EPOCH=${captured.parsed.commitmentEpoch}`);
    console.log(`STATEMENT_HASH=${captured.parsed.statementHash.toString('hex')}`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
    main().catch(error => {
        console.error('Error:', error);
        exit(1);
    });
}
