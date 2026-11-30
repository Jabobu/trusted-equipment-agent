/**
 * Generate a heavy-open proof from live distributed artifacts.
 *
 * This is the role-owned Jetson action-script surface for the tightened
 * distributed flow. It does not create synthetic receipt data. It consumes:
 *   - deployment_manifest.json
 *   - Jetson-local cell_private_state.json
 *   - live_device_bundle.json
 *   - OpeningPackage
 *   - OpeningAuthorization
 *   - Receipt0Ready
 *
 * Output is suitable for ManufacturingChannel.accept_and_open_channel(...).
 */

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { exit } from 'node:process';

import { buildAcceptAndOpenProof } from '../../scripts/generate_accept_and_open_proof.js';
import { buildLiveAcceptAndOpenPackage } from './live_accept_and_open_builder.js';
import {
    LEGACY_NATIVE_BACKEND,
    type ProvingBackendLabel,
    benchmarkRuntimeMetadata,
    parseProvingBackendLabel,
    parseProvingThreads,
    provingBackendConfig,
} from '../../scripts/lib/proving_backend.js';
import { circuitTargetPath } from '../../scripts/lib/circuit_paths.js';
import { packHeavyOpenPublicInputs } from '../../scripts/lib/utils.js';
import { poseidon2Hash } from '../../scripts/lib/vk_whitelist_tree.js';

interface Args {
    manifest?: string;
    privateState?: string;
    registrationBundle?: string;
    openingPackage?: string;
    openingAuthorization?: string;
    receipt0Ready?: string;
    prcTerms?: string;
    out: string;
    backendLabel: ProvingBackendLabel;
    threads: number;
    skipVerify: boolean;
    registryPath?: string;
    circuitPath: string;
}

function usage(): string {
    return `Usage:
  scripts/run_tsx_aztec_runtime.sh apps/cell/generate_live_accept_and_open_proof.ts \\
    --manifest deployment_manifest.json \\
    --private-state cell_private_state.json \\
    --registration-bundle data/live_device_bundle.json \\
    --opening-package OpeningPackage.json \\
    --opening-authorization OpeningAuthorization.json \\
    --receipt0-ready Receipt0Ready.json \\
    --out proof.json

Options:
  --backend NAME       native-unix-socket | native-shared-memory (native witness + proof only).
                       Default: native-unix-socket.
  --threads N          Barretenberg worker threads. Default: 1.
  --native             Compatibility alias for --backend native-unix-socket.
  --skip-verify        Skip local proof verification round-trip.
  --circuit PATH       Default: AZTEC_CIRCUIT_TARGET_DIR/accept_and_open.json.
  --prc-terms PATH     Role-owned PRC agreement terms, required for PRC profile.
  --registry-path P    Optional JSON with { path: string[], index_bits: boolean[] }.
  --help               Show this help.
`;
}

function parseArgs(argv: string[]): Args {
    const args: Args = {
        out: 'data/live_accept_and_open_proof.json',
        backendLabel: 'native-unix-socket',
        threads: 1,
        skipVerify: false,
        circuitPath: circuitTargetPath('accept_and_open.json'),
    };
    for (let i = 0; i < argv.length; i++) {
        const arg = argv[i];
        if (arg === '--help' || arg === '-h') {
            console.log(usage());
            exit(0);
        } else if (arg === '--manifest' && argv[i + 1]) {
            args.manifest = argv[++i];
        } else if (arg === '--private-state' && argv[i + 1]) {
            args.privateState = argv[++i];
        } else if (arg === '--registration-bundle' && argv[i + 1]) {
            args.registrationBundle = argv[++i];
        } else if (arg === '--opening-package' && argv[i + 1]) {
            args.openingPackage = argv[++i];
        } else if (arg === '--opening-authorization' && argv[i + 1]) {
            args.openingAuthorization = argv[++i];
        } else if (arg === '--receipt0-ready' && argv[i + 1]) {
            args.receipt0Ready = argv[++i];
        } else if (arg === '--prc-terms' && argv[i + 1]) {
            args.prcTerms = argv[++i];
        } else if (arg === '--registry-path' && argv[i + 1]) {
            args.registryPath = argv[++i];
        } else if (arg === '--circuit' && argv[i + 1]) {
            args.circuitPath = argv[++i];
        } else if (arg === '--out' && argv[i + 1]) {
            args.out = argv[++i];
        } else if (arg === '--backend' && argv[i + 1]) {
            args.backendLabel = parseProvingBackendLabel(argv[++i]);
        } else if (arg === '--threads' && argv[i + 1]) {
            args.threads = parseProvingThreads(argv[++i]);
        } else if (arg === '--native') {
            args.backendLabel = LEGACY_NATIVE_BACKEND;
        } else if (arg === '--skip-verify') {
            args.skipVerify = true;
        } else {
            throw new Error(`unknown or incomplete argument: ${arg}`);
        }
    }
    for (const key of [
        'manifest',
        'privateState',
        'registrationBundle',
        'openingPackage',
        'openingAuthorization',
        'receipt0Ready',
    ] as const) {
        if (!args[key]) {
            throw new Error(`missing required --${key.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}`);
        }
    }
    return args;
}

export async function main(argv = process.argv.slice(2)) {
    const args = parseArgs(argv);
    const registryPath = args.registryPath
        ? JSON.parse(readFileSync(args.registryPath, 'utf-8'))
        : undefined;
    const golden = await buildLiveAcceptAndOpenPackage({
        manifestPath: args.manifest!,
        privateStatePath: args.privateState!,
        registrationBundlePath: args.registrationBundle!,
        openingPackagePath: args.openingPackage!,
        openingAuthorizationPath: args.openingAuthorization!,
        receipt0ReadyPath: args.receipt0Ready!,
        prcTermsPath: args.prcTerms,
        registryMerklePath: registryPath?.path,
        registryMerkleIndexBits: registryPath?.index_bits,
    });

    const proofBackend = provingBackendConfig(args.backendLabel, args.threads);
    const artifacts = await buildAcceptAndOpenProof({
        golden,
        backend: proofBackend.backend,
        threads: proofBackend.threads,
        skipVerify: args.skipVerify,
        circuitPath: args.circuitPath,
    });
    const publicInputsHash = await poseidon2Hash(
        packHeavyOpenPublicInputs(golden.heavyOpenPublicInputs),
    );

    const out = {
        schema_version: 'live_accept_and_open_proof_v0',
        generated_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
        source: 'live-receipt0',
        vkAsFields: artifacts.vkAsFields,
        vkHash: artifacts.vkHash,
        proofAsFields: artifacts.proofAsFields,
        publicInputs: artifacts.publicInputs,
        publicInputsHash: publicInputsHash.toString(),
        metrics: {
            proof_elapsed_ms: artifacts.metrics.provingTimeMs,
            verify_elapsed_ms: artifacts.metrics.verifyTimeMs,
            backend: proofBackend.backendLabel,
            threads: proofBackend.threads,
            skip_verify: args.skipVerify,
            proof_fields: artifacts.proofAsFields.length,
            vk_fields: artifacts.vkAsFields.length,
            public_inputs: artifacts.publicInputs.length,
        },
        metadata: {
            dealId: golden.dealId.toString(),
            registryRoot: golden.registryRoot.toString(),
            registeredCellLeaf: golden.registeredCellLeaf.toString(),
            admissionProfileCommitment: golden.admissionProfileCommitment.toString(),
            cellCommitment: golden.cellCommitment.toString(),
            deviceBindingCommitment: golden.deviceBindingCommitment.toString(),
            openingAuthorizationHash: golden.openingAuthorizationHash.toString(),
            dealTermsCommitment: golden.dealTermsCommitment.toString(),
            receipt0Hash: golden.receipt0Hash.toString(),
            availabilityEpochSnapshot: golden.availabilityEpochSnapshot.toString(),
            sessionReceiptKeyHash: golden.sessionReceiptKeyHash.toString(),
            clientAuthorizationKeyCommitment: golden.clientAuthorizationKeyCommitment.toString(),
            sessionReceiptKeyCommitment: golden.sessionReceiptKeyCommitment.toString(),
            partialOpenNullifier: golden.partialOpenNullifier.toString(),
            witnessTimeMs: artifacts.metrics.witnessTimeMs,
            provingTimeMs: artifacts.metrics.provingTimeMs,
            verifyTimeMs: artifacts.metrics.verifyTimeMs,
            verificationSkipped: artifacts.metrics.verificationSkipped,
            verificationMode: artifacts.metrics.verificationMode,
            backend: proofBackend.backendLabel,
            threads: proofBackend.threads,
            memoryBeforeProveMb: artifacts.metrics.memoryBeforeProveMb,
            memoryAfterProveMb: artifacts.metrics.memoryAfterProveMb,
            runtime: benchmarkRuntimeMetadata({ circuitPath: artifacts.metrics.circuitPath }),
        },
    };

    mkdirSync(dirname(args.out), { recursive: true });
    writeFileSync(args.out, JSON.stringify(out, null, 2) + '\n');
    console.log('LIVE_ACCEPT_AND_OPEN_PROOF_READY');
    console.log(`PATH=${args.out}`);
    console.log(`PUBLIC_INPUTS_HASH=${out.publicInputsHash}`);
    console.log(`VK_HASH=${artifacts.vkHash}`);
    console.log(`PROOF_ELAPSED_MS=${artifacts.metrics.provingTimeMs}`);
    console.log(`VERIFY_ELAPSED_MS=${artifacts.metrics.verifyTimeMs ?? 'skipped'}`);
    console.log(`PROOF_BACKEND=${proofBackend.backendLabel}`);
    console.log(`PROOF_THREADS=${proofBackend.threads}`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
    main().catch((err) => {
        console.error('Error:', err);
        exit(1);
    });
}
