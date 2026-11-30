import { NativeUltraHonkBackend as UltraHonkBackend } from './lib/native_ultrahonk.js';
import { createNativeBarretenberg } from './lib/proving_backend.js';
/**
 * Generate Heavy-Open Proof (B9 canonical open)
 *
 * Executes the `accept_and_open` circuit (aztec/circuit/accept_and_open)
 * against the shared golden-package builder, generates an UltraHonk proof
 * with recursive verification artifacts, and writes the proof / VK / 14-slot
 * public-input vector to disk.
 *
 * This file is the single source of truth for the heavy-open proof shape:
 * any on-chain call to `ManufacturingChannel.accept_and_open_channel(...)`,
 * any runtime N-series mutation test, and any benchmarking harness should
 * route through `buildAcceptAndOpenProof(...)` rather than re-assemble the
 * private-input bundle by hand.
 *
 * CLI modes:
 *   yarn data:open             — synthetic (golden) happy-path proof
 *   yarn data:open --backend native-unix-socket --threads 4
 *
 * Output: data/accept_and_open_proof.json
 *
 * Prerequisites:
 *   cd circuit && nargo compile --package accept_and_open
 */

import { NativeNoir as Noir } from './lib/native_witness.js';
import { BackendType, deflattenFields } from '@aztec-foundation/bb.js';
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { exit } from 'node:process';

import { Fr } from '@aztec-labs/aztec.js/fields';
import {
    buildGoldenHeavyOpenPackage,
    type GoldenHeavyOpenPackage,
    type GoldenOverrides,
} from './lib/accept_and_open_builder.js';

export { type GoldenHeavyOpenPackage, type GoldenOverrides } from './lib/accept_and_open_builder.js';
import {
    LEGACY_NATIVE_BACKEND,
    type ProvingBackendLabel,
    benchmarkRuntimeMetadata,
    parseProvingBackendLabel,
    parseProvingThreads,
    provingBackendLabelFromType,
    provingBackendConfig,
    provingBackendSummary,
    rssMb,
} from './lib/proving_backend.js';
import { circuitTargetPath } from './lib/circuit_paths.js';
import { packHeavyOpenPublicInputs } from './lib/utils.js';

// ============================================================================
// Circuit input assembly
// ============================================================================

/**
 * Shape of `accept_and_open::main(...)` expressed as the JSON value
 * `Noir.execute(...)` consumes. Key names must match the Noir parameter
 * names in circuit/accept_and_open/src/main.nr — drift here is silent.
 */
export interface AcceptAndOpenCircuitInputs {
    receipt_0_bytes: string[];
    prev_receipt_bytes_zero: string[];
    opening_request: string[];
    platform_attestation_evidence: string[];
    opening_auth_signature: string[];
    admission_authority_key_hash: string;
    commitment_statement: string[];
    commitment_statement_signature: string[];
    registry_merkle_path: string[];
    registry_merkle_index_bits: string[];
    availability_epoch_snapshot: string;
}

const bytes = (buf: Buffer): string[] => Array.from(buf, (b) => b.toString());
const field = (fr: Fr): string => fr.toString();

/** Project a golden package into the exact shape the circuit's `main(...)` expects. */
export function buildAcceptAndOpenInputs(golden: GoldenHeavyOpenPackage): AcceptAndOpenCircuitInputs {
    return {
        receipt_0_bytes: bytes(golden.receipt0Bytes),
        prev_receipt_bytes_zero: bytes(Buffer.alloc(golden.receipt0Bytes.length, 0)),
        opening_request: bytes(golden.openingRequest),
        platform_attestation_evidence: bytes(golden.attestationEvidence),
        opening_auth_signature: bytes(golden.openingAuthSignature),
        admission_authority_key_hash: field(golden.testDevice.admissionAuthorityKeyHash),
        commitment_statement: bytes(golden.commitmentStatement),
        commitment_statement_signature: bytes(golden.commitmentStatementSignature),
        registry_merkle_path: golden.registryMerklePath.map(field),
        registry_merkle_index_bits: golden.registryMerkleIndexBits.map((b) => (b ? '1' : '0')),
        availability_epoch_snapshot: field(golden.availabilityEpochSnapshot),
    };
}

// ============================================================================
// Proof generation
// ============================================================================

export interface AcceptAndOpenProofArtifacts {
    /** Matches Admission Objects v0 + P0b — [receipt0Hash, dealId, 0, registryRoot, dbc, cc, oah, aes, srkh, apc, clientKeyCommitment, receiptKeyCommitment]. */
    publicInputs: string[];
    /** UltraHonk proof as a list of Field strings, suitable for on-chain recursive verify. */
    proofAsFields: string[];
    /** Verification key, flattened to Field strings (115 fields for a UH VK). */
    vkAsFields: string[];
    /** Poseidon2 hash of `vkAsFields` — matches the VK Merkle leaf convention. */
    vkHash: string;
    /** The golden package used — callers that need the private witnesses can reuse it. */
    golden: GoldenHeavyOpenPackage;
    metrics: {
        witnessTimeMs: number;
        provingTimeMs: number;
        verifyTimeMs: number | null;
        verificationSkipped: boolean;
        verificationMode: string;
        backend: ProvingBackendLabel;
        threads: number;
        memoryBeforeProveMb: number;
        memoryAfterProveMb: number;
        circuitPath: string;
        circuitSha256: string | null;
    };
}

export interface AcceptAndOpenProofOptions {
    /** Override any happy-path field on the golden package before proving. Ignored when `golden` is provided. */
    overrides?: GoldenOverrides;
    /**
     * Pre-built golden package to prove against. Required when the caller has
     * already committed on-chain state (DealTermsNote, AvailabilityNote) to
     * specific commitments: rebuilding from overrides here would regenerate
     * random ECDSA keys and diverge on openingAuthorizationHash →
     * dealTermsCommitment → A9 revert. Pass the same package the on-chain
     * setup used.
     */
    golden?: GoldenHeavyOpenPackage;
    /** bb backend. Prefer explicit NativeUnixSocket/NativeSharedMemory for native runs. */
    backend?: BackendType;
    /** Barretenberg worker threads. Defaults to 1 for historical compatibility. */
    threads?: number;
    /** Compiled circuit JSON path. Defaults to AZTEC_CIRCUIT_TARGET_DIR/accept_and_open.json. */
    circuitPath?: string;
    /**
     * If true, skip the final `backend.verifyProof(...)` round-trip. Useful for
     * negative tests that expect `generateProof(...)` to succeed but the proof
     * to be rejected on-chain — most N-series tests keep this false so they
     * catch silent proof-gen corruption too.
     */
    skipVerify?: boolean;
}

/**
 * Single entry point for the heavy-open proof surface. Returns everything a
 * caller (script or test) needs — proof fields, VK fields, 14-slot public
 * input vector — plus the golden package that generated them, so callers can
 * mutate one field and re-run for the N-series.
 */
export async function buildAcceptAndOpenProof(
    options: AcceptAndOpenProofOptions = {},
): Promise<AcceptAndOpenProofArtifacts> {
    const circuitPath = options.circuitPath ?? circuitTargetPath('accept_and_open.json');
    if (!existsSync(circuitPath)) {
        throw new Error(
            `Circuit not found: ${circuitPath}. ` +
            `Run: cd circuit && nargo compile --package accept_and_open`,
        );
    }
    const circuitJson = JSON.parse(readFileSync(circuitPath, 'utf-8'));

    const golden = options.golden ?? await buildGoldenHeavyOpenPackage(options.overrides);
    const inputs = buildAcceptAndOpenInputs(golden);

    const noir = new Noir(circuitJson as any);
    const witnessStart = performance.now();
    const { witness } = await noir.execute(inputs as any);
    const witnessTimeMs = performance.now() - witnessStart;

    const backendType = options.backend ?? BackendType.NativeUnixSocket;
    const threads = options.threads ?? 1;
    const barretenbergAPI = await createNativeBarretenberg({
        threads,
        backend: backendType,
    });
    try {
        const backend = new UltraHonkBackend(circuitJson.bytecode, barretenbergAPI);

        const memoryBeforeProveMb = rssMb();
        const provingStart = performance.now();
        const proofData = await backend.generateProof(witness, {
            verifierTarget: 'noir-recursive',
        });
        const provingTimeMs = performance.now() - provingStart;
        const memoryAfterProveMb = rssMb();

        let verifyTimeMs: number | null = null;
        if (!options.skipVerify) {
            const verifyStart = performance.now();
            const ok = await backend.verifyProof(proofData, { verifierTarget: 'noir-recursive' });
            verifyTimeMs = performance.now() - verifyStart;
            if (!ok) {
                throw new Error('accept_and_open proof failed local bb verifyProof(...)');
            }
        }

        const recursive = await backend.generateRecursiveProofArtifacts(
            proofData.proof,
            proofData.publicInputs.length,
            { verifierTarget: 'noir-recursive' },
        );

        let proofAsFields = recursive.proofAsFields;
        if (proofAsFields.length === 0) {
            proofAsFields = deflattenFields(proofData.proof).map((f) => f.toString());
        }

        // Cross-check the Noir-reported public inputs against the TS-side
        // `packHeavyOpenPublicInputs(...)` pack so any silent reshuffling
        // (circuit vs. packer) fails here, not later on-chain.
        const publicInputs = proofData.publicInputs.map((p: string) => p.toString());
        const expected = packHeavyOpenPublicInputs(golden.heavyOpenPublicInputs).map(field);
        if (publicInputs.length !== expected.length) {
            throw new Error(
                `accept_and_open public-input vector length mismatch: ` +
                `circuit=${publicInputs.length} packer=${expected.length}`,
            );
        }
        for (let i = 0; i < expected.length; i++) {
            // Normalize both sides through Fr so leading-zero / case differences
            // don't show up as false negatives.
            const lhs = new Fr(BigInt(publicInputs[i]));
            const rhs = new Fr(BigInt(expected[i]));
            if (!lhs.equals(rhs)) {
                throw new Error(
                    `accept_and_open public_inputs[${i}] mismatch: ` +
                    `circuit=${publicInputs[i]} packer=${expected[i]}`,
                );
            }
        }

        return {
            publicInputs,
            proofAsFields,
            vkAsFields: recursive.vkAsFields,
            vkHash: recursive.vkHash,
            golden,
            metrics: {
                witnessTimeMs,
                provingTimeMs,
                verifyTimeMs,
                verificationSkipped: options.skipVerify === true,
                verificationMode: 'bb.verifyProof(noir-recursive)',
                backend: provingBackendLabelFromType(backendType),
                threads,
                memoryBeforeProveMb,
                memoryAfterProveMb,
                circuitPath,
                circuitSha256: benchmarkRuntimeMetadata({ circuitPath }).circuitSha256,
            },
        };
    } finally {
        await barretenbergAPI.destroy();
    }
}

// ============================================================================
// CLI
// ============================================================================

function usage(): string {
    return `Usage:
  scripts/run_tsx_aztec_runtime.sh scripts/generate_accept_and_open_proof.ts [options]

Options:
  --backend NAME  native-unix-socket | native-shared-memory (native witness + proof only).
                  Default: native-unix-socket.
  --threads N     Barretenberg worker threads. Default: 1.
  --native        Compatibility alias for --backend native-unix-socket.
  --help          Show this help.
`;
}

function parseCliArgs(argv: string[]): { backendLabel: ProvingBackendLabel; threads: number } {
    const args = {
        backendLabel: 'native-unix-socket' as ProvingBackendLabel,
        threads: 1,
    };
    for (let i = 0; i < argv.length; i++) {
        const arg = argv[i];
        if (arg === '--help' || arg === '-h') {
            console.log(usage());
            exit(0);
        } else if (arg === '--backend' && argv[i + 1]) {
            args.backendLabel = parseProvingBackendLabel(argv[++i]);
        } else if (arg === '--threads' && argv[i + 1]) {
            args.threads = parseProvingThreads(argv[++i]);
        } else if (arg === '--native') {
            args.backendLabel = LEGACY_NATIVE_BACKEND;
        } else {
            throw new Error(`unknown or incomplete argument: ${arg}`);
        }
    }
    return args;
}

async function main() {
    const cli = parseCliArgs(process.argv.slice(2));
    const proofBackend = provingBackendConfig(cli.backendLabel, cli.threads);
    console.log(`Generating heavy-open proof (golden happy-path, ${provingBackendSummary(proofBackend)})\n`);

    console.log('1. Loading compiled accept_and_open circuit');
    const artifacts = await buildAcceptAndOpenProof({
        backend: proofBackend.backend,
        threads: proofBackend.threads,
    });

    console.log('   Circuit execution + proof gen: OK');
    console.log(`   VK size:        ${artifacts.vkAsFields.length} fields`);
    console.log(`   Proof size:     ${artifacts.proofAsFields.length} fields`);
    console.log(`   Public inputs:  ${artifacts.publicInputs.length} (expected 14)`);
    console.log(`   VK hash:        ${artifacts.vkHash}`);
    console.log(`   Prove time:     ${artifacts.metrics.provingTimeMs.toFixed(0)} ms`);
    console.log(`   Verify time:    ${artifacts.metrics.verifyTimeMs?.toFixed(0) ?? 'skipped'} ms`);

    if (!existsSync('data')) mkdirSync('data', { recursive: true });

    const { golden } = artifacts;
    const output = {
        vkAsFields: artifacts.vkAsFields,
        vkHash: artifacts.vkHash,
        proofAsFields: artifacts.proofAsFields,
        publicInputs: artifacts.publicInputs,
        metadata: {
            circuit: 'accept_and_open',
            source: 'synthetic-golden',
            dealId: golden.dealId.toString(),
            registryRoot: golden.registryRoot.toString(),
            cellCommitment: golden.cellCommitment.toString(),
            deviceBindingCommitment: golden.deviceBindingCommitment.toString(),
            openingAuthorizationHash: golden.openingAuthorizationHash.toString(),
            receipt0Hash: golden.receipt0Hash.toString(),
            availabilityEpochSnapshot: golden.availabilityEpochSnapshot.toString(),
            sessionReceiptKeyHash: golden.sessionReceiptKeyHash.toString(),
            clientAuthorizationKeyCommitment: golden.clientAuthorizationKeyCommitment.toString(),
            sessionReceiptKeyCommitment: golden.sessionReceiptKeyCommitment.toString(),
            admissionProfileCommitment: golden.admissionProfileCommitment.toString(),
            backend: proofBackend.backendLabel,
            threads: proofBackend.threads,
            witnessTimeMs: artifacts.metrics.witnessTimeMs,
            provingTimeMs: artifacts.metrics.provingTimeMs,
            verifyTimeMs: artifacts.metrics.verifyTimeMs,
            verificationSkipped: artifacts.metrics.verificationSkipped,
            verificationMode: artifacts.metrics.verificationMode,
            memoryBeforeProveMb: artifacts.metrics.memoryBeforeProveMb,
            memoryAfterProveMb: artifacts.metrics.memoryAfterProveMb,
            runtime: benchmarkRuntimeMetadata({ circuitPath: artifacts.metrics.circuitPath }),
        },
    };

    const outputFile = 'data/accept_and_open_proof.json';
    writeFileSync(outputFile, JSON.stringify(output, null, 2));
    console.log(`\nProof data written to ${outputFile}`);

    console.log('\n=== Heavy-Open Public-Input Vector (§16.14.1) ===');
    const labels = [
        'receipt_0_hash',
        'deal_id',
        'sequence (=0)',
        'registry_root',
        'device_binding_commitment',
        'cell_commitment',
        'opening_authorization_hash',
        'availability_epoch_snapshot',
        'session_receipt_key_hash',
        'admission_profile_commitment',
        'client_authorization_key_commitment',
        'session_receipt_key_commitment',
        'chain_context',
        'registry_address',
    ];
    for (let i = 0; i < artifacts.publicInputs.length; i++) {
        console.log(`  [${i}] ${labels[i] ?? '?'}: ${artifacts.publicInputs[i]}`);
    }

    console.log('\nDone');
    exit();
}

// Run as CLI only if this file is the entry point. Avoids running main()
// when tests `import { buildAcceptAndOpenProof } from './...'`.
const isMain = process.argv[1] && process.argv[1].endsWith('generate_accept_and_open_proof.ts');
if (isMain) {
    main().catch((err) => {
        console.error('Error:', err);
        exit(1);
    });
}
