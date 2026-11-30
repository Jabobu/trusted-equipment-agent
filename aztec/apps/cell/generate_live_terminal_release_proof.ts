import { NativeUltraHonkBackend as UltraHonkBackend } from '../../scripts/lib/native_ultrahonk.js';
import { createNativeBarretenberg } from '../../scripts/lib/proving_backend.js';
/**
 * Generate a terminal_release proof from live distributed receipt evidence.
 *
 * Preferred Cell-local mode consumes the coordinator append-only receipt store
 * and attestation evidence. Compatibility mode still accepts the client
 * live_receipts.json audit capture.
 */

import { Fr } from '@aztec-labs/aztec.js/fields';
import { deflattenFields } from '@aztec-foundation/bb.js';
import { NativeNoir as Noir } from '../../scripts/lib/native_witness.js';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { exit } from 'node:process';

import {
    LEGACY_NATIVE_BACKEND,
    type ProvingBackendLabel,
    benchmarkRuntimeMetadata,
    parseProvingBackendLabel,
    parseProvingThreads,
    provingBackendConfig,
} from '../../scripts/lib/proving_backend.js';
import { circuitTargetPath } from '../../scripts/lib/circuit_paths.js';
import {
    parseAndVerifyPlatformAttestationEvidence,
} from '../../scripts/lib/platform_attestation.js';
import {
    OFF_CLIENT_COSIG,
    OFF_CMD_DIGEST,
    OFF_JOB_ID,
    OFF_ORIGIN_HASH,
    OFF_POST_FK,
    OFF_PREV_HASH,
    OFF_RECEIPT_DOMAIN,
    OFF_SENSOR_DIGEST,
    OFF_SEQUENCE,
    OFF_VERDICT,
    RECEIPT_SIZE,
    RECEIPT_V2_DOMAIN,
    bytes32ToField,
} from '../../scripts/lib/utils.js';

interface Args {
    capture?: string;
    receiptStoreJsonl?: string;
    attestationEvidence?: string;
    out?: string;
    circuitPath: string;
    backendLabel: ProvingBackendLabel;
    threads: number;
}

interface TerminalReleaseInput {
    terminal: Buffer;
    receipt0: Buffer;
    sequence: number;
    expectedTerminalSequence: number;
    jetsonPubkeyX: Buffer;
    jetsonPubkeyY: Buffer;
    source: {
        mode: 'live_receipts_capture' | 'coordinator_receipt_store';
        capturePath?: string;
        receiptStoreJsonl?: string;
        attestationEvidence?: string;
        receiptCount: number;
        signedCommandCount?: number;
    };
}

function usage(): string {
    return `Usage:
  scripts/run_tsx_aztec_runtime.sh apps/cell/generate_live_terminal_release_proof.ts \\
    --capture live_receipts.json \\
    --out live_terminal_release_proof.json

  scripts/run_tsx_aztec_runtime.sh apps/cell/generate_live_terminal_release_proof.ts \\
    --receipt-store-jsonl /opt/manufacturing-cell/runtime/receipts/<job_id>.jsonl \\
    --attestation-evidence opening_attestation_evidence.hex \\
    --out live_terminal_release_proof.json

Options:
  --capture PATH    Client audit capture. Mutually exclusive with --receipt-store-jsonl.
  --receipt-store-jsonl PATH
                    Jetson coordinator append-only receipt log. Reconstructs
                    cosigned receipts from submit + confirm_state events.
  --attestation-evidence PATH
                    Canonical 442-byte platform-attestation evidence. The
                    verified receipt public key is parsed from its transcript.
                    Required with --receipt-store-jsonl.
  --circuit PATH    Default: AZTEC_CIRCUIT_TARGET_DIR/terminal_release.json
  --backend NAME    native-unix-socket | native-shared-memory (native witness + proof only).
                    Default: native-unix-socket.
  --threads N       Barretenberg worker threads. Default: 1.
  --native          Compatibility alias for --backend native-unix-socket.
`;
}

export function parseArgs(argv: string[]): Args {
    const args: Args = {
        circuitPath: circuitTargetPath('terminal_release.json'),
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
    const sourceCount = [args.capture, args.receiptStoreJsonl].filter(Boolean).length;
    if (sourceCount !== 1) {
        throw new Error('provide exactly one of --capture or --receipt-store-jsonl');
    }
    if (args.receiptStoreJsonl && !args.attestationEvidence) {
        throw new Error('--receipt-store-jsonl requires --attestation-evidence');
    }
    if (!args.out) throw new Error('missing --out');
    return args;
}

export async function main(argv: string[] = process.argv.slice(2)) {
    const args = parseArgs(argv);
    const outPath = resolve(args.out!);
    if (!existsSync(args.circuitPath)) {
        throw new Error(`circuit not found: ${args.circuitPath}`);
    }

    const sourceInput = loadTerminalReleaseInput(args);
    const {
        terminal,
        receipt0,
        sequence,
        expectedTerminalSequence,
        jetsonPubkeyX,
        jetsonPubkeyY,
    } = sourceInput;
    if (sequence !== expectedTerminalSequence) {
        throw new Error(
            `last receipt sequence ${sequence} is not close_job sequence ${expectedTerminalSequence}`,
        );
    }
    assertZero(terminal.subarray(OFF_CMD_DIGEST, OFF_CMD_DIGEST + 32), 'terminal command_digest');
    assertZero(terminal.subarray(OFF_SENSOR_DIGEST, OFF_SENSOR_DIGEST + 32), 'terminal sensor_digest');
    assertZero(terminal.subarray(OFF_CLIENT_COSIG, OFF_CLIENT_COSIG + 64), 'terminal client_cosig');
    if (!terminal.subarray(OFF_RECEIPT_DOMAIN, OFF_RECEIPT_DOMAIN + 32).equals(RECEIPT_V2_DOMAIN)) {
        throw new Error('terminal receipt is not receipt-v2');
    }
    const originHash = sha256(receipt0);
    if (!terminal.subarray(OFF_ORIGIN_HASH, OFF_ORIGIN_HASH + 32).equals(originHash)) {
        throw new Error('terminal receipt origin_hash does not match receipt_0 hash');
    }
    if (terminal[OFF_VERDICT] !== 0) {
        throw new Error(`terminal verdict must be ACCEPT/0, got ${terminal[OFF_VERDICT]}`);
    }
    if (terminal[OFF_POST_FK] !== 0) {
        throw new Error(`terminal post_fk_ok must be zero, got ${terminal[OFF_POST_FK]}`);
    }

    const circuitJson = JSON.parse(readFileSync(args.circuitPath, 'utf-8'));
    const inputs = {
        terminal_receipt_bytes: Array.from(terminal),
        jetson_pubkey_x: Array.from(jetsonPubkeyX),
        jetson_pubkey_y: Array.from(jetsonPubkeyY),
    };

    const noir = new Noir(circuitJson as any);
    const witnessStart = performance.now();
    const { witness } = await noir.execute(inputs);
    const witnessTimeMs = performance.now() - witnessStart;
    const proofBackend = provingBackendConfig(args.backendLabel, args.threads);
    const barretenbergAPI = await createNativeBarretenberg({
        threads: proofBackend.threads,
        backend: proofBackend.backend,
    });
    try {
        const backend = new UltraHonkBackend(circuitJson.bytecode, barretenbergAPI);
        const memBefore = process.memoryUsage();
        const provingStart = performance.now();
        const proofData = await backend.generateProof(witness, { verifierTarget: 'noir-recursive' });
        const provingTimeMs = performance.now() - provingStart;
        const memAfter = process.memoryUsage();
        const verifyStart = performance.now();
        const isValid = await backend.verifyProof(proofData, { verifierTarget: 'noir-recursive' });
        const verifyTimeMs = performance.now() - verifyStart;
        if (!isValid) {
            throw new Error('live terminal_release proof failed local verification');
        }
        const recursive = await backend.generateRecursiveProofArtifacts(
            proofData.proof,
            proofData.publicInputs.length,
            { verifierTarget: 'noir-recursive' },
        );
        const proofAsFields = recursive.proofAsFields.length === 0
            ? deflattenFields(proofData.proof).map((f) => f.toString())
            : recursive.proofAsFields;

        const sessionKeyHash = bytes32ToField(sha256(Buffer.concat([jetsonPubkeyX, jetsonPubkeyY])));
        const expected = [
            bytes32ToField(sha256(terminal)),
            bytes32ToField(terminal.subarray(OFF_JOB_ID, OFF_JOB_ID + 32)),
            new Fr(BigInt(sequence)),
            bytes32ToField(terminal.subarray(OFF_PREV_HASH, OFF_PREV_HASH + 32)),
            sessionKeyHash,
            bytes32ToField(originHash),
        ];
        for (let i = 0; i < expected.length; i++) {
            const actual = frFromAny(proofData.publicInputs[i]);
            if (actual.toBigInt() !== expected[i].toBigInt()) {
                throw new Error(`public input ${i} mismatch`);
            }
        }

        const output = {
            schema_version: 'live_terminal_release_proof_v1',
            circuit: 'terminal_release',
            source_capture: sourceInput.source.capturePath,
            source_receipt_store_jsonl: sourceInput.source.receiptStoreJsonl,
            source_attestation_evidence: sourceInput.source.attestationEvidence,
            source_mode: sourceInput.source.mode,
            vkAsFields: recursive.vkAsFields,
            vkHash: recursive.vkHash,
            proofAsFields,
            publicInputs: proofData.publicInputs.map((p: string) => p.toString()),
            metadata: {
                sequence,
                sourceMode: sourceInput.source.mode,
                sourceReceiptCount: sourceInput.source.receiptCount,
                sourceSignedCommandCount: sourceInput.source.signedCommandCount,
                terminalReceiptHash: frHex(expected[0]),
                dealId: frHex(expected[1]),
                prevReceiptHash: frHex(expected[3]),
                sessionReceiptKeyHash: frHex(expected[4]),
                openChainAnchor: frHex(expected[5]),
                witnessTimeMs,
                provingTimeMs,
                verifyTimeMs,
                backend: proofBackend.backendLabel,
                threads: proofBackend.threads,
                memoryBeforeProveMb: Math.round(memBefore.rss / 1024 / 1024),
                memoryAfterProveMb: Math.round(memAfter.rss / 1024 / 1024),
                verificationSkipped: false,
                verificationMode: 'bb.verifyProof(noir-recursive)',
                runtime: benchmarkRuntimeMetadata({ circuitPath: args.circuitPath }),
            },
        };
        mkdirSync(dirname(outPath), { recursive: true });
        writeFileSync(outPath, JSON.stringify(output, null, 2) + '\n');

        console.log('LIVE_TERMINAL_RELEASE_PROOF_READY');
        console.log(`SEQUENCE=${sequence}`);
        console.log(`TERMINAL_RECEIPT_HASH=${frHex(expected[0])}`);
        console.log(`PROOF_BACKEND=${proofBackend.backendLabel}`);
        console.log(`PROOF_THREADS=${proofBackend.threads}`);
        console.log(`PROOF=${outPath}`);
    } finally {
        await barretenbergAPI.destroy();
    }
}

function sha256(data: Buffer | Uint8Array): Buffer {
    return createHash('sha256').update(data).digest();
}

function loadTerminalReleaseInput(args: Args): TerminalReleaseInput {
    if (args.capture) {
        return loadTerminalReleaseInputFromCapture(resolve(args.capture));
    }
    if (args.receiptStoreJsonl) {
        return loadTerminalReleaseInputFromReceiptStore(
            resolve(args.receiptStoreJsonl),
            resolve(args.attestationEvidence!),
        );
    }
    throw new Error('provide exactly one of --capture or --receipt-store-jsonl');
}

function loadTerminalReleaseInputFromCapture(capturePath: string): TerminalReleaseInput {
    if (!existsSync(capturePath)) {
        throw new Error(`capture not found: ${capturePath}`);
    }
    const capture = JSON.parse(readFileSync(capturePath, 'utf-8'));
    const receipts: any[] = capture.receipts ?? [];
    if (receipts.length < 2) {
        throw new Error('capture must include receipt 0 plus a terminal close receipt');
    }
    const terminalEntry = receipts[receipts.length - 1];
    const receipt0Entry = receipts.find((entry: any) => Number(entry.sequence) === 0);
    if (receipt0Entry === undefined) {
        throw new Error('capture is missing receipt sequence 0');
    }
    const terminal = hexBuffer(terminalEntry.receipt_hex, RECEIPT_SIZE, 'terminal receipt');
    const receipt0 = hexBuffer(receipt0Entry.receipt_hex, RECEIPT_SIZE, 'receipt0');
    const signedCommands = Array.isArray(capture.signed_commands)
        ? capture.signed_commands
        : [];
    const pubkey = readJetsonPubkeyFromCapture(capture);
    return {
        terminal,
        receipt0,
        sequence: terminal.readUInt32LE(OFF_SEQUENCE),
        expectedTerminalSequence: signedCommands.length + 1,
        jetsonPubkeyX: pubkey.subarray(0, 32),
        jetsonPubkeyY: pubkey.subarray(32, 64),
        source: {
            mode: 'live_receipts_capture',
            capturePath,
            receiptCount: receipts.length,
            signedCommandCount: signedCommands.length,
        },
    };
}

function loadTerminalReleaseInputFromReceiptStore(
    receiptStoreJsonl: string,
    attestationEvidence: string,
): TerminalReleaseInput {
    if (!existsSync(receiptStoreJsonl)) {
        throw new Error(`receipt store JSONL not found: ${receiptStoreJsonl}`);
    }
    const events = readReceiptStoreEvents(receiptStoreJsonl);
    const reconstructed = reconstructConfirmedReceipts(events);
    if (reconstructed.receipts.length < 2) {
        throw new Error(
            'receipt store must reconstruct receipt 0 plus a terminal close receipt',
        );
    }
    const receipt0 = reconstructed.receipts.find((receipt) => {
        return receipt.readUInt32LE(OFF_SEQUENCE) === 0;
    });
    if (!receipt0) {
        throw new Error('receipt store is missing confirmed receipt sequence 0');
    }
    if (!reconstructed.terminalReceipt) {
        throw new Error('receipt store is missing a close_job terminal receipt');
    }
    const pubkey = readReceiptPublicKeyFromAttestationEvidence(attestationEvidence);
    return {
        terminal: reconstructed.terminalReceipt,
        receipt0,
        sequence: reconstructed.terminalReceipt.readUInt32LE(OFF_SEQUENCE),
        expectedTerminalSequence: reconstructed.expectedTerminalSequence,
        jetsonPubkeyX: pubkey.subarray(0, 32),
        jetsonPubkeyY: pubkey.subarray(32, 64),
        source: {
            mode: 'coordinator_receipt_store',
            receiptStoreJsonl,
            attestationEvidence,
            receiptCount: reconstructed.receipts.length,
        },
    };
}

function readReceiptStoreEvents(receiptStoreJsonl: string): any[] {
    return readFileSync(receiptStoreJsonl, 'utf-8')
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter(Boolean)
        .map((line, index) => {
            try {
                return JSON.parse(line);
            } catch (err) {
                throw new Error(`receipt store JSONL line ${index + 1} is not valid JSON: ${err}`);
            }
        });
}

export function reconstructConfirmedReceipts(events: any[]): {
    receipts: Buffer[];
    terminalReceipt?: Buffer;
    expectedTerminalSequence: number;
} {
    const receipts: Buffer[] = [];
    let pendingReceiptHex: string | undefined;
    let terminalReceipt: Buffer | undefined;
    let prcTerminal = false;
    let prcConfirmed = false;

    for (const [index, event] of events.entries()) {
        const name = event?.event;
        if (name === 'begin_job') {
            pendingReceiptHex = requireReceiptHex(event, index);
        } else if (name === 'confirm_state') {
            if (typeof event.receipt === 'string') {
                const receipt = hexBuffer(event.receipt, RECEIPT_SIZE, `receipt store line ${index + 1} receipt`);
                receipts.push(receipt);
                pendingReceiptHex = undefined;
            } else {
                if (!pendingReceiptHex) {
                    throw new Error(
                        `receipt store line ${index + 1} confirm_state has no pending receipt`,
                    );
                }
                const receipt = patchClientCosig(
                    pendingReceiptHex,
                    requireHexString(event.client_cosig, `receipt store line ${index + 1} client_cosig`),
                );
                receipts.push(receipt);
                pendingReceiptHex = undefined;
            }
        } else if (name === 'prc_receipt_confirmed') {
            prcConfirmed = true;
            const receipt = hexBuffer(event.receipt, RECEIPT_SIZE, `receipt store line ${index + 1} receipt`);
            const sequence = receipt.readUInt32LE(OFF_SEQUENCE);
            const previous = receipts[receipts.length - 1];
            if (!previous || terminalReceipt) throw new Error('PRC confirmation requires an active confirmed prefix');
            const previousSequence = previous.readUInt32LE(OFF_SEQUENCE);
            if (sequence === previousSequence && receipt.equals(previous)) continue;
            if (sequence !== previousSequence + 1 || !receipt.subarray(OFF_PREV_HASH, OFF_PREV_HASH + 32).equals(sha256(previous))) {
                throw new Error('PRC confirmation does not extend the confirmed receipt prefix');
            }
            receipts.push(receipt);
            pendingReceiptHex = undefined;
        } else if (name === 'close_job' || name === 'prc_abort_pending_close') {
            const receipt = hexBuffer(
                event.receipt ?? event.terminal_receipt,
                RECEIPT_SIZE,
                `receipt store line ${index + 1} terminal receipt`,
            );
            if (name === 'prc_abort_pending_close' || (name === 'close_job' && prcConfirmed)) {
                const previous = receipts[receipts.length - 1];
                if (!previous || terminalReceipt || receipt.readUInt32LE(OFF_SEQUENCE) !== previous.readUInt32LE(OFF_SEQUENCE) + 1 ||
                    !receipt.subarray(OFF_PREV_HASH, OFF_PREV_HASH + 32).equals(sha256(previous))) {
                    throw new Error('PRC terminal does not extend the confirmed receipt prefix');
                }
                prcTerminal = true;
            }
            receipts.push(receipt);
            terminalReceipt = receipt;
            pendingReceiptHex = undefined;
        }
    }
    // Without a PRC confirmation the terminal directly follows Receipt0.
    return { receipts, terminalReceipt,
        expectedTerminalSequence: prcTerminal ? receipts[receipts.length - 2].readUInt32LE(OFF_SEQUENCE) + 1 : 1 };
}

function patchClientCosig(receiptHex: string, clientCosigHex: string): Buffer {
    const receipt = Buffer.from(cleanHex(receiptHex, 'pending receipt'), 'hex');
    const clientCosig = hexBuffer(clientCosigHex, 64, 'client_cosig');
    if (receipt.length !== RECEIPT_SIZE) {
        throw new Error(`pending receipt must be ${RECEIPT_SIZE} bytes, got ${receipt.length}`);
    }
    if (!receipt.subarray(OFF_RECEIPT_DOMAIN, OFF_RECEIPT_DOMAIN + 32).equals(RECEIPT_V2_DOMAIN)) {
        throw new Error('pending receipt is not receipt-v2');
    }
    clientCosig.copy(receipt, OFF_CLIENT_COSIG);
    return receipt;
}

function requireReceiptHex(event: any, index: number): string {
    return requireHexString(event?.receipt, `receipt store line ${index + 1} receipt`);
}

function requireHexString(value: unknown, name: string): string {
    if (typeof value !== 'string') {
        throw new Error(`${name} must be hex string`);
    }
    return value;
}

function readReceiptPublicKeyFromAttestationEvidence(attestationEvidence: string): Buffer {
    if (!existsSync(attestationEvidence)) {
        throw new Error(`attestation evidence not found: ${attestationEvidence}`);
    }
    const evidence = Buffer.from(
        cleanHex(
            readFileSync(attestationEvidence, 'utf-8').trim(),
            'attestation evidence',
        ),
        'hex',
    );
    return parseAndVerifyPlatformAttestationEvidence(evidence).receiptPublicKey;
}

function readJetsonPubkeyFromCapture(capture: any): Buffer {
    if (typeof capture.jetson_pubkey_hex === 'string') {
        return hexBuffer(capture.jetson_pubkey_hex, 64, 'jetson_pubkey_hex');
    }
    const pubkeyX = hexBuffer(capture.jetson_pubkey_x, 32, 'jetson_pubkey_x');
    const pubkeyY = hexBuffer(capture.jetson_pubkey_y, 32, 'jetson_pubkey_y');
    return Buffer.concat([pubkeyX, pubkeyY]);
}

function assertZero(buf: Buffer, name: string) {
    if (!buf.equals(Buffer.alloc(buf.length))) {
        throw new Error(`${name} must be zero for terminal_release`);
    }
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

function frFromAny(value: any): Fr {
    const text = value.toString();
    return text.startsWith('0x') ? Fr.fromString(text) : new Fr(BigInt(text));
}

function frHex(value: Fr): string {
    return `0x${value.toBigInt().toString(16).padStart(64, '0')}`;
}

if (import.meta.url === `file://${process.argv[1]}`) {
    main().catch((err) => {
        console.error('Error:', err);
        exit(1);
    });
}
