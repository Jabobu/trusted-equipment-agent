import { existsSync, readFileSync } from 'node:fs';
import { describe, expect, test } from 'vitest';

const WORKSPACE = 'circuit/Nargo.toml';
const RECEIPT_ONLY_NARGO = 'circuit/base_cosig_receipt_only/Nargo.toml';
const RECEIPT_ONLY_SOURCE = 'circuit/base_cosig_receipt_only/src/main.nr';
const LIVE_PROOF_BUILDER = 'apps/client/generate_live_cosig_proof.ts';
const SETTLEMENT_PROOF_CORE = 'scripts/lib/settlement_proof_core.ts';
const UTILS_SOURCE = 'scripts/lib/utils.ts';

describe('receipt-only settlement source policy', () => {
    test('receipt-only is the sole settlement package', () => {
        const workspace = readFileSync(WORKSPACE, 'utf-8');
        const nargo = readFileSync(RECEIPT_ONLY_NARGO, 'utf-8');
        const utilsSource = readFileSync(UTILS_SOURCE, 'utf-8');

        expect(workspace).not.toMatch(/"base_cosig",/);
        expect(workspace).toContain('"base_cosig_receipt_only"');
        expect(existsSync('circuit/base_cosig')).toBe(false);
        expect(nargo).toContain('name = "receipt_base_cosig_receipt_only"');
        expect(nargo).toContain('receipt_lib = { path = "../receipt_lib" }');
        expect(utilsSource).toContain('SETTLEMENT_RECEIPT_ONLY_CIRCUIT_NAME');
        expect(utilsSource).toContain('receipt_base_cosig_receipt_only');
        expect(utilsSource).toContain('SETTLEMENT_RECEIPT_ONLY_CIRCUIT_PATH');
        expect(utilsSource).toContain('receipt_base_cosig_receipt_only.json');
        expect(utilsSource).toContain('SETTLEMENT_RECEIPT_ONLY_PROOF_SCHEMA');
        expect(utilsSource).toContain('live_receipt_only_cosig_proof_v1');
    });

    test('receipt-only circuit has no raw command or sensor byte inputs', () => {
        const source = readFileSync(RECEIPT_ONLY_SOURCE, 'utf-8');

        expect(source).toContain(') -> pub [Field; 6]');
        expect(source).toContain('receipt_bytes: [u8; RECEIPT_SIZE]');
        expect(source).toContain('jetson_pubkey_x: [u8; 32]');
        expect(source).toContain('jetson_pubkey_y: [u8; 32]');
        expect(source).toContain('client_pubkey_x: [u8; 32]');
        expect(source).toContain('client_pubkey_y: [u8; 32]');

        expect(source).not.toMatch(/\bcommand_data\b/);
        expect(source).not.toMatch(/\bcommand_data_len\b/);
        expect(source).not.toMatch(/\bsensor_data\b/);
        expect(source).not.toMatch(/\bsensor_data_len\b/);
        expect(source).not.toContain('MAX_CMD_SIZE');
        expect(source).not.toContain('MAX_SENSOR_SIZE');
        // The only command-digest use is the terminal/non-work sentinel check;
        // the receipt-only circuit still does not parse command bytes.
        expect(source.match(/extract_bytes_32\(receipt_bytes, OFF_CMD_DIGEST\)/g)).toHaveLength(1);
        expect(source).toContain('Receipt-only settlement requires a work command digest');
        expect(source).not.toContain('OFF_SENSOR_DIGEST');
        expect(source).not.toContain('sha256_var');
    });

    test('receipt-only circuit preserves state-channel checks and six output order', () => {
        const source = readFileSync(RECEIPT_ONLY_SOURCE, 'utf-8');

        expect(source).toContain('assert_receipt_v2_domain(receipt_bytes)');
        expect(source).toContain('ecdsa_secp256r1::verify_signature');
        expect(source).toContain('OFF_CLIENT_COSIG + i');
        expect(source).toContain('assert(sequence_u32 != 0');
        expect(source).toContain('assert_origin_nonzero(receipt_bytes)');
        expect(source).toContain('let origin_hash = extract_origin_hash(receipt_bytes)');
        expect(source).toContain('receipt_bytes[OFF_VERDICT] == 0');
        expect(source).toContain('Receipt-only settlement requires ACCEPT verdict');
        expect(source).toContain('let open_chain_anchor_field = bytes32_to_field(origin_hash)');
        expect(source).toContain('compute_client_authorization_key_commitment');
        expect(source).toContain('compute_session_receipt_key_commitment');

        expect(source).toMatch(
            /\[\s*receipt_hash_field,\s*job_id_field,\s*sequence,\s*open_chain_anchor_field,\s*client_authorization_key_commitment,\s*session_receipt_key_commitment,\s*\]/s,
        );
    });

    test('live proof builder is receipt-only and proof-focused', () => {
        const source = readFileSync(LIVE_PROOF_BUILDER, 'utf-8');

        expect(source).toContain("circuitTargetPath('receipt_base_cosig_receipt_only.json')");
        expect(source).toContain('DEFAULT_RECEIPT_ONLY_CIRCUIT_PATH');
        expect(source).toContain('SETTLEMENT_RECEIPT_ONLY_CIRCUIT_NAME');
        expect(source).toContain('SETTLEMENT_RECEIPT_ONLY_PROOF_SCHEMA');
        expect(source).toContain('runSettlementProofCore');
        expect(source).toContain('live_receipts.json');
        expect(source).toContain('receiptBySequence');
        expect(source).toContain('latestCosignedNonzeroReceiptSequence');
        expect(source).toContain('OFF_CLIENT_COSIG');

        expect(source).not.toContain('--evidence-preflight-json');
        expect(source).not.toContain('advancing_cosign_ready');
        expect(source).not.toContain('Q9_VERIFY_READY_FOR_ADVANCING_CONFIRM');
        expect(source).not.toContain('assertReceiptOnlyEvidencePreflight');
        expect(source).not.toContain('receipt-only settlement requires ACCEPT receipt');
        expect(source).not.toContain('OFF_VERDICT');
        expect(source).not.toContain('VERDICT_ACCEPT');
        expect(source).not.toContain('new Noir');
        expect(source).not.toContain('new UltraHonkBackend');
        expect(source).not.toContain('generateRecursiveProofArtifacts');
        expect(source).not.toContain('legacy-digest');
        expect(source).not.toContain('digest-bound');
    });

    test('settlement proof core is capture-agnostic and workflow-agnostic', () => {
        const source = readFileSync(SETTLEMENT_PROOF_CORE, 'utf-8');

        expect(source).toContain('runSettlementProofCore');
        expect(source).toContain('new Noir');
        expect(source).toContain('new UltraHonkBackend');
        expect(source).toContain('generateProof');
        expect(source).toContain('verifyProof');
        expect(source).toContain('generateRecursiveProofArtifacts');
        expect(source).toContain("settlementMode: 'receipt-only'");
        expect(source).toContain('computeClientAuthorizationKeyCommitment');
        expect(source).toContain('computeSessionReceiptKeyCommitment');
        expect(source).toContain('commandDigestFromReceipt: params.receiptBytes');
        expect(source).toContain('.subarray(OFF_CMD_DIGEST, OFF_CMD_DIGEST + 32)');
        expect(source).toContain('sensorDigestFromReceipt: params.receiptBytes');
        expect(source).toContain('.subarray(OFF_SENSOR_DIGEST, OFF_SENSOR_DIGEST + 32)');

        expect(source).not.toContain('live_receipts');
        expect(source).not.toContain('signed_commands');
        expect(source).not.toContain('commandDigest:');
        expect(source).not.toContain('prevReceiptHashBytes:');
        expect(source).not.toContain('commandDataLen:');
        expect(source).not.toContain("mode: SettlementProofMode");
        expect(source).not.toContain('JSON.parse(readFileSync');
        expect(source).not.toContain('existsSync');
        expect(source).not.toContain('writeFileSync');
        expect(source).not.toContain('process.argv');
        expect(source).not.toContain('--evidence-preflight-json');
        expect(source).not.toContain('advancing_cosign_ready');
        expect(source).not.toContain('Q9_VERIFY_READY_FOR_ADVANCING_CONFIRM');
        expect(source).not.toContain('assertReceiptOnlyEvidencePreflight');
    });
});
