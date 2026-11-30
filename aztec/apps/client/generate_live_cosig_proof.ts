/**
 * Generate a settlement proof from a live distributed receipt capture.
 *
 * This is the settlement proof for the real distributed flow. It consumes the
 * latest mutually co-signed q9 receipt from live_receipts.json, not the
 * TA-unilateral close_job receipt.
 *
 * Evidence verification remains a caller policy step before co-signing; this
 * runner builds the sole supported receipt-only settlement proof.
 */

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { exit } from 'node:process';

import {
    LEGACY_NATIVE_BACKEND,
    type ProvingBackendLabel,
    benchmarkRuntimeMetadata,
    parseProvingBackendLabel,
    parseProvingThreads,
} from '../../scripts/lib/proving_backend.js';
import { circuitTargetPath } from '../../scripts/lib/circuit_paths.js';
import { reconstructConfirmedReceipts } from '../cell/generate_live_terminal_release_proof.js';
import { parseAndVerifyPlatformAttestationEvidence } from '../../scripts/lib/platform_attestation.js';
import { runSettlementProofCore } from '../../scripts/lib/settlement_proof_core.js';
import {
    OFF_CLIENT_COSIG,
    OFF_SEQUENCE,
    RECEIPT_SIZE,
    SETTLEMENT_RECEIPT_ONLY_CIRCUIT_NAME,
    SETTLEMENT_RECEIPT_ONLY_PROOF_SCHEMA,
} from '../../scripts/lib/utils.js';

const DEFAULT_RECEIPT_ONLY_CIRCUIT_PATH = circuitTargetPath('receipt_base_cosig_receipt_only.json');

interface Args {
    capture?: string;
    receiptStoreJsonl?: string;
    attestationEvidence?: string;
    out?: string;
    sequence?: number;
    circuitPath: string;
    backendLabel: ProvingBackendLabel;
    threads: number;
}

function usage(): string {
    return `Usage:
  scripts/run_tsx_aztec_runtime.sh apps/client/generate_live_cosig_proof.ts \\
    --capture live_receipts.json \\
    --out live_cosig_proof.json

Options:
  --receipt-store-jsonl PATH  Coordinator receipt store (instead of --capture).
  --attestation-evidence PATH Required with --receipt-store-jsonl.
  --sequence N       Settlement receipt sequence. Default: latest co-signed
                     nonzero receipt.
  --circuit PATH     Default: AZTEC_CIRCUIT_TARGET_DIR/receipt_base_cosig_receipt_only.json
  --backend NAME     native-unix-socket | native-shared-memory (native witness + proof only).
                     Default: native-unix-socket.
  --threads N        Barretenberg worker threads. Default: 1.
  --native           Compatibility alias for --backend native-unix-socket.
`;
}

export function parseArgs(argv: string[]): Args {
    const args: Args = {
        circuitPath: DEFAULT_RECEIPT_ONLY_CIRCUIT_PATH,
        backendLabel: 'native-unix-socket',
        threads: 1,
    };
    for (let i = 0; i < argv.length; i++) {
        const arg = argv[i];
        if (arg === '--help' || arg === '-h') {
            console.log(usage());
            exit(0);
        } else if (arg === '--capture' && argv[i + 1]) {
            args.capture = argv[++i];
        } else if (arg === '--receipt-store-jsonl' && argv[i + 1]) {
            args.receiptStoreJsonl = argv[++i];
        } else if (arg === '--attestation-evidence' && argv[i + 1]) {
            args.attestationEvidence = argv[++i];
        } else if (arg === '--out' && argv[i + 1]) {
            args.out = argv[++i];
        } else if (arg === '--sequence' && argv[i + 1]) {
            args.sequence = Number(argv[++i]);
        } else if (arg === '--circuit' && argv[i + 1]) {
            args.circuitPath = argv[++i];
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
    if (Number(Boolean(args.capture)) + Number(Boolean(args.receiptStoreJsonl)) !== 1) throw new Error('provide exactly one of --capture or --receipt-store-jsonl');
    if (args.receiptStoreJsonl && !args.attestationEvidence) throw new Error('--receipt-store-jsonl requires --attestation-evidence');
    if (!args.out) throw new Error('missing --out');
    return args;
}

export async function main(argv = process.argv.slice(2)) {
    const args = parseArgs(argv);
    const capturePath = resolve(args.capture ?? args.receiptStoreJsonl!);
    const outPath = resolve(args.out!);
    if (!existsSync(capturePath)) {
        throw new Error(`capture not found: ${capturePath}`);
    }

    const capture = args.receiptStoreJsonl
        ? receiptStoreCapture(readFileSync(capturePath, 'utf-8'), readFileSync(resolve(args.attestationEvidence!), 'utf-8'))
        : JSON.parse(readFileSync(capturePath, 'utf-8'));
    const sequence = args.sequence ?? latestCosignedNonzeroReceiptSequence(capture);
    if (!Number.isInteger(sequence) || sequence < 1) {
        throw new Error(`invalid settlement sequence: ${sequence}`);
    }
    const receiptEntry = receiptBySequence(capture, sequence);
    const receipt0Entry = receiptBySequence(capture, 0);
    const receipt = hexBuffer(receiptEntry.receipt_hex, RECEIPT_SIZE, `receipt seq=${sequence}`);
    const receipt0 = hexBuffer(receipt0Entry.receipt_hex, RECEIPT_SIZE, 'receipt seq=0');
    if (receipt.subarray(OFF_CLIENT_COSIG, OFF_CLIENT_COSIG + 64).equals(Buffer.alloc(64))) throw new Error('settlement receipt is not co-signed');

    const jetsonPubkeyX = hexBuffer(capture.jetson_pubkey_x, 32, 'jetson_pubkey_x');
    const jetsonPubkeyY = hexBuffer(capture.jetson_pubkey_y, 32, 'jetson_pubkey_y');
    const clientPubkeyX = hexBuffer(capture.client_pubkey_x, 32, 'client_pubkey_x');
    const clientPubkeyY = hexBuffer(capture.client_pubkey_y, 32, 'client_pubkey_y');

    if (!existsSync(args.circuitPath)) {
        throw new Error(`circuit not found: ${args.circuitPath}`);
    }
    const circuitJson = JSON.parse(readFileSync(args.circuitPath, 'utf-8'));

    const result = await runSettlementProofCore({
        sequence,
        receiptBytes: receipt,
        receipt0Bytes: receipt0,
        jetsonPubkeyX,
        jetsonPubkeyY,
        clientPubkeyX,
        clientPubkeyY,
        circuitJson,
        schemaVersion: SETTLEMENT_RECEIPT_ONLY_PROOF_SCHEMA,
        circuitName: SETTLEMENT_RECEIPT_ONLY_CIRCUIT_NAME,
        sourceCapture: capturePath,
        backendLabel: args.backendLabel,
        threads: args.threads,
        runtimeMetadata: benchmarkRuntimeMetadata({ circuitPath: args.circuitPath }),
    });

    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, JSON.stringify(result.artifact, null, 2) + '\n');

    console.log(result.readyMarker);
    console.log(`SEQUENCE=${result.sequence}`);
    console.log(`PUBLIC_RECEIPT_HASH=${result.publicReceiptHash}`);
    console.log(`DEAL_ID=${result.dealId}`);
    console.log(`PROOF_BACKEND=${result.backendLabel}`);
    console.log(`PROOF_THREADS=${result.threads}`);
    console.log(`PROOF=${outPath}`);
}

export function receiptStoreCapture(jsonl: string, attestationEvidence: string): any {
    const events = jsonl.split(/\r?\n/).filter(line => line.trim()).map((line, index) => {
        try { return JSON.parse(line); } catch { throw new Error(`invalid receipt store JSON at line ${index + 1}`); }
    });
    const begin = events.find(event => event.event === 'begin_job');
    const client = hexBuffer(begin?.client_pubkey, 64, 'begin_job.client_pubkey');
    const evidence = Buffer.from(cleanHex(attestationEvidence.trim(), 'attestation evidence'), 'hex');
    const jetson = parseAndVerifyPlatformAttestationEvidence(evidence).receiptPublicKey;
    const reconstructed = reconstructConfirmedReceipts(events);
    // A terminal receipt is unilateral and must never be used for settlement.
    const receipts = reconstructed.receipts.filter(receipt => receipt !== reconstructed.terminalReceipt)
        .map(receipt => ({ sequence: receipt.readUInt32LE(OFF_SEQUENCE), receipt_hex: receipt.toString('hex') }));
    return {
        receipts,
        jetson_pubkey_x: jetson.subarray(0, 32).toString('hex'),
        jetson_pubkey_y: jetson.subarray(32).toString('hex'),
        client_pubkey_x: client.subarray(0, 32).toString('hex'),
        client_pubkey_y: client.subarray(32).toString('hex'),
    };
}

function receiptBySequence(capture: any, sequence: number): any {
    const entry = (capture.receipts ?? []).find((item: any) => Number(item.sequence) === sequence);
    if (entry === undefined) {
        throw new Error(`missing receipt sequence ${sequence}`);
    }
    return entry;
}

function latestCosignedNonzeroReceiptSequence(capture: any): number {
    const sequences = (capture.receipts ?? [])
        .filter((item: any) => Number.isInteger(Number(item.sequence)) && Number(item.sequence) > 0)
        .filter((item: any) => {
            const receipt = hexBuffer(
                item.receipt_hex,
                RECEIPT_SIZE,
                `receipt seq=${Number(item.sequence)}`,
            );
            return !receipt
                .subarray(OFF_CLIENT_COSIG, OFF_CLIENT_COSIG + 64)
                .equals(Buffer.alloc(64));
        })
        .map((item: any) => Number(item.sequence));
    if (sequences.length === 0) {
        throw new Error('receipt-only settlement capture has no co-signed nonzero receipt');
    }
    return Math.max(...sequences);
}

function cleanHex(value: unknown, name: string): string {
    if (typeof value !== 'string') {
        throw new Error(`${name} must be hex string`);
    }
    const text = value.replace(/^0x/, '').toLowerCase();
    if (!/^[0-9a-f]*$/.test(text) || text.length % 2 !== 0) {
        throw new Error(`${name} is not valid hex`);
    }
    return text;
}

function hexBuffer(value: unknown, len: number, name: string): Buffer {
    const buf = Buffer.from(cleanHex(value, name), 'hex');
    if (buf.length !== len) {
        throw new Error(`${name} must be ${len} bytes, got ${buf.length}`);
    }
    return buf;
}

if (import.meta.url === `file://${process.argv[1]}`) {
    main().catch((err) => {
        console.error('Error:', err);
        exit(1);
    });
}
