/** Synthetic settlement fixture; preserves the actual receipt-only settlement core. */
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { buildGoldenHeavyOpenPackage } from './lib/accept_and_open_builder.js';
import { runSettlementProofCore } from './lib/settlement_proof_core.js';
import { benchmarkRuntimeMetadata, parseProvingBackendLabel, parseProvingThreads } from './lib/proving_backend.js';
import { cleanup } from './lib/vk_whitelist_tree.js';
import {
    OFF_JETSON_SIG, OFF_CLIENT_COSIG,
    buildMockReceipt, signReceipt, cosignReceipt, fieldToJobIdBytes,
    SETTLEMENT_RECEIPT_ONLY_CIRCUIT_PATH,
    SETTLEMENT_RECEIPT_ONLY_CIRCUIT_NAME,
    SETTLEMENT_RECEIPT_ONLY_PROOF_SCHEMA,
} from './lib/utils.js';

async function main() {
    let backendLabel = parseProvingBackendLabel('native');
    let threads = 1;
    const argv = process.argv.slice(2);
    for (let i = 0; i < argv.length; i++) {
        if (argv[i] === '--backend' && argv[i + 1]) backendLabel = parseProvingBackendLabel(argv[++i]);
        else if (argv[i] === '--threads' && argv[i + 1]) threads = parseProvingThreads(argv[++i]);
        else throw new Error(`unknown or incomplete argument: ${argv[i]}`);
    }
    const golden = await buildGoldenHeavyOpenPackage();
    const originHash = createHash('sha256').update(golden.receipt0Bytes).digest();
    const receipt = buildMockReceipt({
        jobId: fieldToJobIdBytes(golden.dealId), sequence: 1,
        prevHash: originHash, originHash,
        commandDigest: createHash('sha256').update('native-settlement-fixture').digest(),
        timestampMs: 1_700_000_000_001n,
    });
    signReceipt(receipt, golden.jetsonEcdsaKey.privateKey).copy(receipt, OFF_JETSON_SIG);
    cosignReceipt(receipt, golden.clientEcdsaKey.privateKey).copy(receipt, OFF_CLIENT_COSIG);
    try {
        const result = await runSettlementProofCore({
            sequence: 1, receiptBytes: receipt, receipt0Bytes: golden.receipt0Bytes,
            jetsonPubkeyX: golden.jetsonEcdsaKey.pubkeyX, jetsonPubkeyY: golden.jetsonEcdsaKey.pubkeyY,
            clientPubkeyX: golden.clientEcdsaKey.pubkeyX, clientPubkeyY: golden.clientEcdsaKey.pubkeyY,
            circuitJson: JSON.parse(readFileSync(SETTLEMENT_RECEIPT_ONLY_CIRCUIT_PATH, 'utf8')),
            schemaVersion: SETTLEMENT_RECEIPT_ONLY_PROOF_SCHEMA, circuitName: SETTLEMENT_RECEIPT_ONLY_CIRCUIT_NAME,
            backendLabel, threads,
            runtimeMetadata: benchmarkRuntimeMetadata({ circuitPath: SETTLEMENT_RECEIPT_ONLY_CIRCUIT_PATH }),
        });
        writeFileSync('data/receipt_only_proof.json', JSON.stringify(result.artifact, null, 2) + '\n');
        console.log(result.readyMarker);
    } finally { await cleanup(); }
}
main().catch(error => { console.error(error); process.exitCode = 1; });
