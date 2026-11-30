import { NativeUltraHonkBackend as UltraHonkBackend } from './lib/native_ultrahonk.js';
import { createNativeBarretenberg } from './lib/proving_backend.js';
/**
 * Generate Terminal-Release Proof (B4f)
 *
 * Executes the `terminal_release` circuit (aztec/circuit/terminal_release)
 * against a golden terminal-release package chained from the golden heavy-open
 * package, generates an UltraHonk proof with recursive verification artifacts,
 * and writes the proof / VK / 6-slot public-input vector to disk.
 *
 * This is the single source of truth for the terminal-release proof shape;
 * on-chain calls to `ManufacturingChannel.terminal_release(...)` and runtime
 * N-series mutation tests should route through `buildTerminalReleaseProof(...)`
 * rather than re-assemble the private inputs by hand.
 *
 * CLI modes:
 *   yarn data:release           -- synthetic (golden) happy-path proof
 *   yarn data:release --backend native-unix-socket --threads 4
 *
 * Output: data/terminal_release_proof.json
 *
 * Prerequisites:
 *   cd circuit && nargo compile --package terminal_release
 */

import { NativeNoir as Noir } from './lib/native_witness.js';
import { BackendType, deflattenFields } from '@aztec-foundation/bb.js';
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { exit } from 'node:process';

import { Fr } from '@aztec-labs/aztec.js/fields';
import {
    buildGoldenHeavyOpenPackage,
    type GoldenHeavyOpenPackage,
} from './lib/accept_and_open_builder.js';
import {
    buildGoldenTerminalReleasePackage,
    type GoldenTerminalRelease,
    type TerminalReleaseOverrides,
} from './lib/terminal_release_builder.js';
import {
    LEGACY_NATIVE_BACKEND,
    benchmarkRuntimeMetadata,
    type ProvingBackendLabel,
    parseProvingBackendLabel,
    parseProvingThreads,
    provingBackendConfig,
    provingBackendSummary,
} from './lib/proving_backend.js';
import { circuitTargetPath } from './lib/circuit_paths.js';
import { packTerminalReleasePublicInputs } from './lib/utils.js';

export {
    type GoldenTerminalRelease,
    type TerminalReleaseOverrides,
} from './lib/terminal_release_builder.js';

// ============================================================================
// Circuit input assembly
// ============================================================================

/**
 * Shape of `terminal_release::main(...)` expressed as the JSON value
 * `Noir.execute(...)` consumes. Key names must match the Noir parameter names
 * in circuit/terminal_release/src/main.nr -- drift here is silent.
 */
export interface TerminalReleaseCircuitInputs {
    terminal_receipt_bytes: string[];
    jetson_pubkey_x: string[];
    jetson_pubkey_y: string[];
}

const bytes = (buf: Buffer): string[] => Array.from(buf, (b) => b.toString());
const field = (fr: Fr): string => fr.toString();

/** Project a golden package into the exact shape the circuit's `main(...)` expects. */
export function buildTerminalReleaseInputs(
    golden: GoldenTerminalRelease,
    signerPubkey: { pubkeyX: Buffer; pubkeyY: Buffer },
): TerminalReleaseCircuitInputs {
    return {
        terminal_receipt_bytes: bytes(golden.terminalReceiptBytes),
        jetson_pubkey_x: bytes(signerPubkey.pubkeyX),
        jetson_pubkey_y: bytes(signerPubkey.pubkeyY),
    };
}

// ============================================================================
// Proof generation
// ============================================================================

export interface TerminalReleaseProofArtifacts {
    /** Matches §16.12 -- [terminalReceiptHash, dealId, sequence, prevReceiptHash, srkh, openAnchor]. */
    publicInputs: string[];
    proofAsFields: string[];
    vkAsFields: string[];
    vkHash: string;
    openGolden: GoldenHeavyOpenPackage;
    release: GoldenTerminalRelease;
    metrics: { witnessTimeMs: number; provingTimeMs: number; verifyTimeMs: number | null };
}

export interface TerminalReleaseProofOptions {
    /** Override terminal-release builder fields (signer, prev_hash, verdict, ...). */
    overrides?: TerminalReleaseOverrides;
    /**
     * Pre-built heavy-open package to chain from. Required when the caller has
     * already committed on-chain state to specific commitments (SessionKeyNote,
     * latest_receipt_hash): rebuilding here would regenerate keys and diverge.
     */
    openGolden?: GoldenHeavyOpenPackage;
    /** Pre-built terminal-release package (overrides the builder chain above). */
    release?: GoldenTerminalRelease;
    backend?: BackendType;
    threads?: number;
    circuitPath?: string;
    /**
     * If true, skip the final `backend.verifyProof(...)` round-trip. Useful for
     * negative tests that expect generateProof to succeed but the proof to be
     * rejected on-chain.
     */
    skipVerify?: boolean;
}

export async function buildTerminalReleaseProof(
    options: TerminalReleaseProofOptions = {},
): Promise<TerminalReleaseProofArtifacts> {
    const circuitPath = options.circuitPath ?? circuitTargetPath('terminal_release.json');
    if (!existsSync(circuitPath)) {
        throw new Error(
            `Circuit not found: ${circuitPath}. ` +
            `Run: cd circuit && nargo compile --package terminal_release`,
        );
    }
    const circuitJson = JSON.parse(readFileSync(circuitPath, 'utf-8'));

    const openGolden = options.openGolden ?? await buildGoldenHeavyOpenPackage();
    const release = options.release
        ?? buildGoldenTerminalReleasePackage(openGolden, options.overrides);

    // The private witness for (jpx, jpy) must be the key that actually signed
    // the receipt -- otherwise T9 (ECDSA verify) will fail witness gen. For
    // the wrong-signer canary, the builder installs an override key and the
    // resulting key hash diverges from openGolden.sessionReceiptKeyHash, so
    // R5 fires on-chain (but the proof itself still generates cleanly).
    const signerKey = options.overrides?.signerKey ?? openGolden.jetsonEcdsaKey;
    const inputs = buildTerminalReleaseInputs(release, signerKey);

    const noir = new Noir(circuitJson as any);
    const witnessStart = performance.now();
    const { witness } = await noir.execute(inputs as any);
    const witnessTimeMs = performance.now() - witnessStart;

    const barretenbergAPI = await createNativeBarretenberg({
        threads: options.threads ?? 1,
        backend: options.backend ?? BackendType.NativeUnixSocket,
    });
    try {
        const backend = new UltraHonkBackend(circuitJson.bytecode, barretenbergAPI);

        const provingStart = performance.now();
        const proofData = await backend.generateProof(witness, {
            verifierTarget: 'noir-recursive',
        });

        const provingTimeMs = performance.now() - provingStart;
        let verifyTimeMs: number | null = null;
        if (!options.skipVerify) {
            const verifyStart = performance.now();
            const ok = await backend.verifyProof(proofData, { verifierTarget: 'noir-recursive' });
            verifyTimeMs = performance.now() - verifyStart;
            if (!ok) {
                throw new Error('terminal_release proof failed local bb verifyProof(...)');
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

        // Cross-check circuit-reported public inputs against the TS packer.
        const publicInputs = proofData.publicInputs.map((p: string) => p.toString());
        const expected = packTerminalReleasePublicInputs(release.terminalReleasePublicInputs).map(field);
        if (publicInputs.length !== expected.length) {
            throw new Error(
                `terminal_release public-input vector length mismatch: ` +
                `circuit=${publicInputs.length} packer=${expected.length}`,
            );
        }
        for (let i = 0; i < expected.length; i++) {
            const lhs = new Fr(BigInt(publicInputs[i]));
            const rhs = new Fr(BigInt(expected[i]));
            if (!lhs.equals(rhs)) {
                throw new Error(
                    `terminal_release public_inputs[${i}] mismatch: ` +
                    `circuit=${publicInputs[i]} packer=${expected[i]}`,
                );
            }
        }

        return {
            publicInputs,
            proofAsFields,
            vkAsFields: recursive.vkAsFields,
            vkHash: recursive.vkHash,
            openGolden,
            release,
            metrics: { witnessTimeMs, provingTimeMs, verifyTimeMs },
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
  scripts/run_tsx_aztec_runtime.sh scripts/generate_terminal_release_proof.ts [options]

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
    console.log(`Generating terminal-release proof (golden happy-path, ${provingBackendSummary(proofBackend)})\n`);

    console.log('1. Loading compiled terminal_release circuit');
    const artifacts = await buildTerminalReleaseProof({
        backend: proofBackend.backend,
        threads: proofBackend.threads,
    });

    console.log('   Circuit execution + proof gen: OK');
    console.log(`   VK size:        ${artifacts.vkAsFields.length} fields`);
    console.log(`   Proof size:     ${artifacts.proofAsFields.length} fields`);
    console.log(`   Public inputs:  ${artifacts.publicInputs.length} (expected 6)`);
    console.log(`   VK hash:        ${artifacts.vkHash}`);

    if (!existsSync('data')) mkdirSync('data', { recursive: true });

    const { release, openGolden } = artifacts;
    const output = {
        vkAsFields: artifacts.vkAsFields,
        vkHash: artifacts.vkHash,
        proofAsFields: artifacts.proofAsFields,
        publicInputs: artifacts.publicInputs,
        metadata: {
            circuit: 'terminal_release',
            source: 'synthetic-golden',
            ...artifacts.metrics,
            verificationSkipped: false,
            verificationMode: 'bb.verifyProof(noir-recursive)',
            runtime: benchmarkRuntimeMetadata({ circuitPath: circuitTargetPath('terminal_release.json') }),
            dealId: openGolden.dealId.toString(),
            terminalReceiptHash: release.terminalReceiptHash.toString(),
            prevReceiptHash: release.prevReceiptHash.toString(),
            sessionReceiptKeyHash: release.terminalReleasePublicInputs.sessionReceiptKeyHash.toString(),
            openChainAnchor: release.terminalReleasePublicInputs.openChainAnchor.toString(),
            sequence: release.sequence,
            backend: proofBackend.backendLabel,
            threads: proofBackend.threads,
        },
    };

    const outputFile = 'data/terminal_release_proof.json';
    writeFileSync(outputFile, JSON.stringify(output, null, 2));
    console.log(`\nProof data written to ${outputFile}`);

    console.log('\n=== Terminal-Release Public-Input Vector (§16.12) ===');
    const labels = [
        'terminal_receipt_hash',
        'deal_id',
        'sequence',
        'prev_receipt_hash',
        'session_receipt_key_hash',
        'open_chain_anchor',
    ];
    for (let i = 0; i < artifacts.publicInputs.length; i++) {
        console.log(`  [${i}] ${labels[i] ?? '?'}: ${artifacts.publicInputs[i]}`);
    }

    console.log('\nDone');
    exit();
}

const isMain = process.argv[1] && process.argv[1].endsWith('generate_terminal_release_proof.ts');
if (isMain) {
    main().catch((err) => {
        console.error('Error:', err);
        exit(1);
    });
}
