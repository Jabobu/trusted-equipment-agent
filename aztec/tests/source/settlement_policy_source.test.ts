import { readFileSync } from 'node:fs';
import { describe, expect, test } from 'vitest';

const CONTRACT_SOURCE = 'contract/src/main.nr';
const CLIENT_CLOSE_SOURCE = 'apps/client/distributed_client_close_finalize.ts';
const CELL_DISPUTE_SOURCE = 'apps/cell/distributed_cell_dispute.ts';
const CLIENT_ZERO_WORK_SOURCE = 'apps/client/distributed_client_zero_work_close.ts';
const CLIENT_ZERO_WORK_FINALIZE_SOURCE = 'apps/client/distributed_client_zero_work_finalize.ts';
const FULL_DEMO_SOURCE = 'scripts/full_demo.ts';
const CELL_TERMINAL_RELEASE_SOURCE = 'apps/cell/distributed_cell_terminal_release.ts';
const LIVE_TERMINAL_RELEASE_PROOF_SOURCE = 'apps/cell/generate_live_terminal_release_proof.ts';
const UTILS_SOURCE = 'scripts/lib/utils.ts';
const ONCHAIN_PREFLIGHT_SOURCE = 'scripts/lib/onchain_preflight.ts';
const MANUFACTURING_TEST_SOURCE = 'tests/sandbox/manufacturing_channel.test.ts';
const DEVICE_REGISTRY_TEST_SOURCE = 'tests/sandbox/device_registry.test.ts';
const REGISTRY_SOURCE = 'registry_contract/src/main.nr';
const DISTRIBUTED_BOOTSTRAP_SOURCE = 'apps/cell/distributed_bootstrap_deploy.ts';
const DISTRIBUTED_COMPLETE_REGISTRATION_SOURCE =
    'apps/cell/distributed_complete_registration.ts';
const DISTRIBUTED_REGISTRY_MANIFEST_SOURCE =
    'scripts/lib/distributed_registry_manifest.ts';
const ACCEPT_AND_OPEN_CIRCUIT_SOURCE = 'circuit/accept_and_open/src/main.nr';

describe('settlement contract source policy', () => {
    test('close and finalize use explicit VK input and proof-public Receipt0 binding', () => {
        const closeFinalize = readFileSync(CLIENT_CLOSE_SOURCE, 'utf-8');

        expect(closeFinalize).toContain("'--vk-whitelist'");
        expect(closeFinalize).toContain('loadVkWhitelistTree(resolve(args.vkWhitelist))');
        expect(closeFinalize).toContain("proof.publicInputs?.[3], 'proof.publicInputs[3]'");
        expect(closeFinalize).not.toContain('readJson(proof.source_capture');
        expect(closeFinalize).not.toContain('loadVkWhitelistTree()');
    });

    test('Cell dispute actor consumes the canonical generated settlement proof schema', () => {
        const dispute = readFileSync(CELL_DISPUTE_SOURCE, 'utf-8');

        expect(dispute).toContain('SETTLEMENT_RECEIPT_ONLY_PROOF_SCHEMA');
        expect(dispute).toContain("'--vk-whitelist'");
        expect(dispute).toContain('loadVkWhitelistTree(resolve(args.vkWhitelist))');
        expect(dispute).not.toContain("'receipt_base_cosig_receipt_only_proof_v1'");
    });

    test('distributed lifecycle consumes the exact atomic registration manifest fields', () => {
        const registration = readFileSync(DISTRIBUTED_COMPLETE_REGISTRATION_SOURCE, 'utf-8');
        const closeFinalize = readFileSync(CLIENT_CLOSE_SOURCE, 'utf-8');
        const zeroWorkFinalize = readFileSync(CLIENT_ZERO_WORK_FINALIZE_SOURCE, 'utf-8');
        const handoff = readFileSync(DISTRIBUTED_REGISTRY_MANIFEST_SOURCE, 'utf-8');
        const utils = readFileSync(UTILS_SOURCE, 'utf-8');

        for (const field of [
            'admission_authority_key_hash',
            'verification_policy_id',
        ]) {
            expect(registration).toContain(field);
            expect(handoff).toContain(`requiredField('${field}')`);
        }
        expect(closeFinalize).toContain('registryDeploymentFieldsFromManifest(manifest)');
        expect(closeFinalize).toContain('assertClosePendingContinuationPreflight');
        expect(closeFinalize).toContain('aztecNode.getTxReceipt');
        expect(closeFinalize).toContain('args.continueClosePending');
        expect(closeFinalize).toContain('CLOSE_REUSED=');
        expect(zeroWorkFinalize).toContain('registryDeploymentFieldsFromManifest(manifest)');
        for (const stale of ['oem_ca_pubkey_hash', 'verification_policy_id_v0']) {
            expect(closeFinalize).not.toContain(stale);
            expect(zeroWorkFinalize).not.toContain(stale);
        }
        expect(utils).toContain('admissionAuthorityKeyHash: Fr');
        expect(utils).toContain('verificationPolicyId?: Fr');
        expect(utils).not.toContain('verificationPolicyIdV0');
    });

    test('Registry freezes the same V1 authority identity and metadata names as proofs', () => {
        const registry = readFileSync(REGISTRY_SOURCE, 'utf-8');

        expect(registry).toContain('fn compute_registration_authority_id(');
        expect(registry).toContain('admission_authority_key_hash: Field');
        expect(registry).toContain('0x54, 0x59, 0x5f, 0x56, 0x31');
        expect(registry).toContain('get_admission_authority_key_hash');
        expect(registry).toContain('get_verification_policy_id');
        expect(registry).not.toContain('MFG_REGISTRATION_AUTHORITY_V0');
        expect(registry).not.toContain('verification_policy_id_v0');
        expect(registry).not.toContain('oem_ca_pubkey_hash');
    });

    test('close and dispute pin settlement proofs to settlement leaf 0', () => {
        const source = readContractSource();

        expect(source).toMatch(/global\s+VK_LEAF_SETTLEMENT:\s*Field\s*=\s*0;/);
        expect(countMatches(source, /assert\(vk_leaf_index == VK_LEAF_SETTLEMENT/g))
            .toBe(2);
        expect(source).toContain('SM1: wrong settlement VK leaf');
    });

    test('close and dispute reject over-max evidence before storing sequence', () => {
        const source = readContractSource();
        const closePrivate = functionBlock(source, 'fn close_channel');
        const disputePrivate = functionBlock(source, 'fn dispute');
        const closePublic = functionBlock(source, 'fn _close_channel_public');
        const disputePublic = functionBlock(source, 'fn _dispute_public');

        expect(closePrivate).toContain('SM2: settled_sequence exceeds max_transitions');
        expect(disputePrivate).toContain('SM2: evidence_sequence exceeds max_transitions');
        expect(closePrivate.indexOf('SM2: settled_sequence exceeds max_transitions'))
            .toBeLessThan(closePrivate.indexOf('self.enqueue_self._close_channel_public'));
        expect(disputePrivate.indexOf('SM2: evidence_sequence exceeds max_transitions'))
            .toBeLessThan(disputePrivate.indexOf('self.enqueue_self._dispute_public'));
        expect(closePublic).not.toContain('max_transitions: Field');
        expect(disputePublic).not.toContain('max_transitions: Field');
    });

    test('deal init bounds max_transitions to receipt sequence domain', () => {
        const source = readContractSource();
        const initPrivate = functionBlock(source, 'fn init_and_deposit');

        expect(initPrivate).toContain('Max transitions cannot be zero');
        expect(initPrivate).toContain('Max transitions exceeds u32');
    });

    test('close and dispute require six-output settlement binding ABI', () => {
        const source = readContractSource();
        const closePrivate = functionBlock(source, 'fn close_channel');
        const disputePrivate = functionBlock(source, 'fn dispute');
        const closePublic = functionBlock(source, 'fn _close_channel_public');
        const disputePublic = functionBlock(source, 'fn _dispute_public');

        for (const block of [closePrivate, disputePrivate]) {
            expect(block).toContain('public_inputs: [Field; 6]');
            expect(block).toContain('settlement public_inputs length != 6');
            expect(block).toContain('let open_chain_anchor = public_inputs[3]');
            expect(block).toContain('let client_authorization_key_commitment = public_inputs[4]');
            expect(block).toContain('let session_receipt_key_commitment = public_inputs[5]');
        }

        for (const block of [closePublic, disputePublic]) {
            expect(block).toContain('SM3: settlement open anchor mismatch');
            expect(block).toContain('SM4: settlement client key commitment mismatch');
            expect(block).toContain('SM5: settlement receipt key commitment mismatch');
        }
    });

    test('zero-work close is proofless ticket-authorized receipt0 close', () => {
        const source = readContractSource();
        const zeroPrivate = functionBlock(source, 'fn zero_work_close');
        const zeroPublic = functionBlock(source, 'fn _zero_work_close_public');

        expect(zeroPrivate).not.toContain('verification_key');
        expect(zeroPrivate).not.toContain('proof:');
        expect(zeroPrivate).not.toContain('vk_merkle_path');
        expect(zeroPrivate).not.toContain('verify_honk_proof');
        expect(zeroPrivate).toContain('self.storage.deal_terms');
        expect(zeroPrivate).toContain('self.storage.settlement_routing');
        expect(zeroPrivate).toContain('routing.deal_terms_commitment == public_dtc');
        expect(zeroPrivate).toContain('self.storage.settlement_tickets');
        expect(zeroPrivate).toContain('.pop_notes(ticket_opts.set_limit(1))');
        expect(zeroPrivate).toContain('self.enqueue_self._zero_work_close_public()');

        expect(zeroPublic).toContain('assert(status == STATUS_OPEN');
        expect(zeroPublic).toContain('assert(anchor != 0');
        expect(zeroPublic).toContain('self.storage.status.write(STATUS_CLOSE_PENDING)');
        expect(zeroPublic).toContain('self.storage.final_receipt_hash.write(anchor)');
        expect(zeroPublic).toContain('self.storage.settled_sequence.write(0)');
    });

    test('settlement lifecycle has one close-pending dispute entry', () => {
        const source = readContractSource();
        const closePublic = functionBlock(source, 'fn _close_channel_public');
        const zeroPublic = functionBlock(source, 'fn _zero_work_close_public');
        const disputePublic = functionBlock(source, 'fn _dispute_public');
        const finalizePublic = functionBlock(source, 'fn _finalize_public');

        expect(source).toContain('global STATUS_CLOSE_PENDING: Field = 2;');
        expect(source).not.toContain('STATUS_' + 'CLO' + 'SED');
        expect(closePublic).toContain('self.storage.status.write(STATUS_CLOSE_PENDING)');
        expect(zeroPublic).toContain('self.storage.status.write(STATUS_CLOSE_PENDING)');
        expect(disputePublic).toContain(
            'assert(status == STATUS_CLOSE_PENDING, "Channel not close pending")',
        );
        expect(disputePublic).not.toContain('status == STATUS_OPEN');
        expect(disputePublic).toContain('Challenge window expired');
        expect(disputePublic).toContain(
            '(evidence_sequence as u32) > (current_settled as u32)',
        );
        expect(finalizePublic).toContain(
            '(status == STATUS_CLOSE_PENDING) | (status == STATUS_DISPUTED)',
        );
    });

    test('live client settlement wrapper pins the receipt_base_cosig_receipt_only leaf', () => {
        const source = readFileSync(CLIENT_CLOSE_SOURCE, 'utf-8');

        expect(source).not.toContain('--vk-leaf-index N');
        expect(source).not.toContain('vkLeafIndex:');
        expect(source).toContain('generateProof(VK_LEAF_SETTLEMENT, layers)');
        expect(source).toContain('new Fr(BigInt(VK_LEAF_SETTLEMENT))');
        expect(source).toContain('assertSettlementVkSlot(vkTree)');
        expect(source).toContain('assertSettlementProofVkMatchesWhitelist({ proof, vkTree, manifest })');
        expect(source.indexOf('assertSettlementProofVkMatchesWhitelist({ proof, vkTree, manifest })'))
            .toBeLessThan(source.indexOf('buildTree(vkHashes)'));
    });

    test('client zero-work close tooling is proofless and postconditioned', () => {
        const source = readFileSync(CLIENT_ZERO_WORK_SOURCE, 'utf-8');

        expect(source).toContain('distributed_client_zero_work_close');
        expect(source).toContain('--proof');
        expect(source).toContain('is not supported for zero-work close');
        expect(source).not.toContain('assertSettlementProofVkMatchesWhitelist');
        expect(source).not.toContain('buildTree(');
        expect(source).not.toContain('generateProof(');
        expect(source).not.toContain('close_channel(');
        expect(source).not.toContain('.finalize(');
        expect(source).toContain('zero_work_close()');
        expect(source).toContain('requireStatus(before.status, STATUS_OPEN');
        expect(source).toContain('zero-work close requires latest_receipt_hash != 0');
        expect(source).toContain('requireStatus(after.status, STATUS_CLOSE_PENDING');
        expect(source).toContain('requireFrEqual(after.finalReceiptHash, before.latestReceiptHash');
        expect(source).toContain('after.settledSequence !== 0n');
        expect(source).toContain('finalize_claimed_settled_sequence');
        expect(source).toContain('proofless finalize(0) action is required');
        expect(source).toContain('createTestWallet(');
        expect(source).toContain('{ alias: actor.walletAlias, ephemeral: false, reuseExisting: true }');
        expect(source).not.toContain('EmbeddedWallet.create');
        expect(source).not.toContain('ContractInitializationStatus');
        expect(source).not.toContain('getContractMetadata');
        expect(source).not.toContain('prepared client wallet is not initialized');
        expect(source).toContain('registerAndVerifyPublishedContractInstance');
    });

    test('client zero-work finalize tooling is proofless and finalize-only', () => {
        const source = readFileSync(CLIENT_ZERO_WORK_FINALIZE_SOURCE, 'utf-8');

        expect(source).toContain('distributed_client_zero_work_finalize');
        expect(source).toContain('--proof');
        expect(source).toContain('is not supported for zero-work finalize');
        expect(source).not.toContain('assertSettlementProofVkMatchesWhitelist');
        expect(source).not.toContain('buildTree(');
        expect(source).not.toContain('generateProof(');
        expect(source).not.toContain('close_channel(');
        expect(source).not.toContain('.terminal_release(');
        expect(source).not.toContain('runTerminalReleaseBatch');
        expect(source).toContain('advanceBlocksByDeploy');
        expect(source).toContain('requireStatus(state.status, STATUS_CLOSE_PENDING');
        expect(source).toContain('zero-work finalize requires latest_receipt_hash != 0');
        expect(source).toContain('requireFrEqual(state.finalReceiptHash, state.latestReceiptHash');
        expect(source).toContain('zero-work finalize requires settled_sequence=0');
        expect(source).toContain('channel.methods.finalize(');
        expect(source).toContain('new Fr(0n)');
        expect(source).toContain('requireStatus(after.status, STATUS_FINALIZED');
        expect(source).toContain('requireFrEqual(after.finalReceiptHash, before.finalReceiptHash');
        expect(source).toContain('distributed_zero_work_finalize_v0');
        expect(source).toContain('required_terminal_prev_receipt_hash');
        expect(source).toContain('createTestWallet(');
        expect(source).toContain('{ alias: actor.walletAlias, ephemeral: false, reuseExisting: true }');
        expect(source).not.toContain('EmbeddedWallet.create');
        expect(source).not.toContain('ContractInitializationStatus');
        expect(source).not.toContain('getContractMetadata');
        expect(source).not.toContain('prepared client wallet is not initialized');
    });

    test('zero-work terminal release sequencing stays finalized-state gated', () => {
        const preflight = readFileSync(ONCHAIN_PREFLIGHT_SOURCE, 'utf-8');
        const release = readFileSync(CELL_TERMINAL_RELEASE_SOURCE, 'utf-8');
        const proof = readFileSync(LIVE_TERMINAL_RELEASE_PROOF_SOURCE, 'utf-8');
        const closeFinalize = readFileSync(CLIENT_CLOSE_SOURCE, 'utf-8');

        expect(preflight).toContain("requireStatus(params.state.status, STATUS_FINALIZED, 'terminal release')");
        expect(preflight).toContain('requireFrEqual(metadataPrev, params.state.finalReceiptHash');
        expect(preflight).toContain('requireFrEqual(publicInputPrev, params.state.finalReceiptHash');
        expect(preflight).toMatch(/requireFrEqual\(\s*metadataOpenAnchor,\s*params\.state\.latestReceiptHash/);
        expect(preflight).toMatch(/requireFrEqual\(\s*publicInputOpenAnchor,\s*params\.state\.latestReceiptHash/);

        expect(release).toContain('assertTerminalReleasePreflight({ state: onchain, proof })');
        // Pre-final release (contract R4) is only reachable through the explicit flag.
        expect(release).toContain("arg === '--before-finalization'");
        expect(release).toContain('if (args.beforeFinalization) {\n            assertTerminalReleaseBeforeFinalizationPreflight({ state: onchain, proof });');
        expect(release).toContain('runTerminalReleaseBatch');
        expect(release).toContain('ManufacturingChannel.terminal_release + DeviceRegistry.release_after_terminal_receipt');

        expect(proof).toContain('--receipt-store-jsonl');
        expect(proof).toContain('--attestation-evidence');
        expect(proof).not.toContain('--jetson-pubkey-hex');
        expect(proof).toContain('parseAndVerifyPlatformAttestationEvidence(evidence)');
        expect(proof).toContain('.receiptPublicKey');
        expect(proof).not.toContain('evidenceHex.slice(0, 128)');
        expect(proof).toContain("mode: 'coordinator_receipt_store'");
        expect(proof).toContain('reconstructConfirmedReceipts(events)');
        expect(proof).toContain('patchClientCosig');
        expect(proof).toContain('capture must include receipt 0 plus a terminal close receipt');
        expect(proof).toContain('expectedTerminalSequence: signedCommands.length + 1');
        expect(proof).toContain('expectedTerminalSequence: reconstructed.expectedTerminalSequence');
        expect(proof).not.toContain('submit_q9_pickplace');
        expect(proof).not.toContain('q9_abort_pending_close');
        expect(proof).toContain('PRC terminal does not extend the confirmed receipt prefix');
        expect(proof).toContain('terminal receipt origin_hash does not match receipt_0 hash');
        expect(proof).toContain('terminal client_cosig');

        expect(closeFinalize).toContain('missing --proof');
        expect(closeFinalize).toContain('.close_channel(');
    });

    test('settlement wrappers use only the receipt-only slot', () => {
        const utils = readFileSync(UTILS_SOURCE, 'utf-8');
        expect(utils).toContain('function assertSettlementVkSlot');
        expect(utils).toContain('assertNamedSettlementVkSlot');
        expect(utils).toContain('SETTLEMENT_RECEIPT_ONLY_CIRCUIT_NAME');
        expect(utils).toContain('SETTLEMENT_RECEIPT_ONLY_CIRCUIT_PATH');
        expect(utils).not.toContain('LEGACY_DIGEST_BOUND_SETTLEMENT');
        expect(utils).toContain('vkTree.leaves[VK_LEAF_SETTLEMENT] !== slot.vkHash');

        const closeFinalizeSource = readFileSync(CLIENT_CLOSE_SOURCE, 'utf-8');
        expect(closeFinalizeSource).toContain('assertSettlementVkSlot(vkTree)');
        expect(closeFinalizeSource).toContain('generateProof(VK_LEAF_SETTLEMENT, layers)');
        const zeroWorkSource = readFileSync(CLIENT_ZERO_WORK_SOURCE, 'utf-8');
        expect(zeroWorkSource).not.toContain('assertSettlementVkSlot');
        expect(zeroWorkSource).not.toContain('VK_LEAF_SETTLEMENT');
        const zeroWorkFinalizeSource = readFileSync(CLIENT_ZERO_WORK_FINALIZE_SOURCE, 'utf-8');
        expect(zeroWorkFinalizeSource).not.toContain('assertSettlementVkSlot');
        expect(zeroWorkFinalizeSource).not.toContain('VK_LEAF_SETTLEMENT');

        const fullDemoSource = readFileSync(FULL_DEMO_SOURCE, 'utf-8');
        expect(fullDemoSource).toContain('assertSettlementVkSlot(vkTree)');
        expect(fullDemoSource).toContain('generateProof(VK_LEAF_SETTLEMENT, layers)');
        expect(fullDemoSource).toContain('runSettlementProofCore');
        expect(fullDemoSource).not.toContain('mode:');
        expect(fullDemoSource).toContain('SETTLEMENT_RECEIPT_ONLY_CIRCUIT_PATH');
    });

    test('direct sandbox tests cover wrong settlement leaf paths', () => {
        const source = readFileSync(MANUFACTURING_TEST_SOURCE, 'utf-8');

        expect(source).toContain('should reject close with wrong settlement VK leaf');
        expect(source).toContain('should reject dispute with wrong settlement VK leaf');
        expect(countMatches(source, /new Fr\(BigInt\(VK_LEAF_ACCEPT_AND_OPEN\)\)/g))
            .toBeGreaterThanOrEqual(2);
    });

    test('direct sandbox tests cover settlement anchor and key binding paths', () => {
        const source = readFileSync(MANUFACTURING_TEST_SOURCE, 'utf-8');

        expect(source).toContain('should reject close with wrong settlement open anchor');
        expect(source).toContain('should reject close with wrong settlement client key commitment');
        expect(source).toContain('should reject close with wrong settlement receipt key commitment');
        expect(source).toContain('SM3 close correctly rejected wrong settlement open anchor');
        expect(source).toContain('SM4 close correctly rejected wrong client key commitment');
        expect(source).toContain('SM5 close correctly rejected wrong receipt key commitment');
    });

    test('direct sandbox tests cover zero-work close semantics', () => {
        const source = readFileSync(MANUFACTURING_TEST_SOURCE, 'utf-8');

        expect(source).toContain(
            'zero_work_close closes an opened receipt0-only channel at sequence 0',
        );
        expect(source).toContain(
            'zero_work_close finalize pays zero task earnings and refunds client escrow',
        );
        expect(source).toContain(
            'zero_work_close rejects third-party callers without settlement notes',
        );
        expect(source).toContain('zero_work_close rejects after nonzero close');
        expect(source).toContain('zero_work_close rejects after dispute');
        expect(source).toContain(
            'dispute can override zero_work_close with a higher co-signed receipt',
        );
        expect(source).toContain('dispute_lower_sequence_reverts');
    });

    test('direct sandbox tests cover close-pending transition guards', () => {
        const source = readFileSync(MANUFACTURING_TEST_SOURCE, 'utf-8');

        expect(source).toContain('should reject direct dispute and finalize from OPEN');
        expect(source).toContain('should allow a strictly higher dispute within challenge window');
        expect(source).toContain('should reject dispute after challenge window expires');
        expect(source).toContain('should reject premature finalize');
        expect(source).toContain('should finalize after dispute and challenge window');
        expect(source).toContain('DM1 monotonicity rejects equal-sequence dispute');
        expect(source).toContain('DM1 rejects a strictly lower sequence');
        expect(source).toContain('STATUS_CLOSE_PENDING');
        expect(source).not.toContain('STATUS_' + 'CLO' + 'SED');
    });

    test('direct sandbox tests park over-max evidence until receipt-v2', () => {
        const source = readFileSync(MANUFACTURING_TEST_SOURCE, 'utf-8');

        expect(source).not.toContain('data/cosig_proof_overmax.json');
        expect(source).toContain('should reject close with over-max settlement sequence (receipt-v2)');
        expect(source).toContain('should reject dispute with over-max settlement sequence (receipt-v2)');
        expect(source).not.toContain('test.skip(\'should reject close with over-max settlement sequence (receipt-v2)\'');
        expect(source).not.toContain('test.skip(\'should reject dispute with over-max settlement sequence (receipt-v2)\'');
        expect(source).toContain('sequence > maxTransitions');
    });

    test('accept/open publishes and stores P0b settlement key commitments', () => {
        const contract = readContractSource();
        const acceptCircuit = readFileSync(ACCEPT_AND_OPEN_CIRCUIT_SOURCE, 'utf-8');
        const utils = readFileSync(UTILS_SOURCE, 'utf-8');

        expect(acceptCircuit).toContain('client_authorization_key_commitment');
        expect(acceptCircuit).toContain('session_receipt_key_commitment');
        expect(acceptCircuit).toContain(') -> pub [Field; 14]');

        expect(contract).toContain('client_authorization_key_commitment: PublicMutable<Field, Context>');
        expect(contract).toContain('session_receipt_key_commitment: PublicMutable<Field, Context>');
        expect(contract).toContain('public_inputs: [Field; 14]');
        expect(contract).toContain('public_inputs.len() == 14');
        expect(contract).toContain('let client_authorization_key_commitment = public_inputs[10]');
        expect(contract).toContain('let session_receipt_key_commitment = public_inputs[11]');
        expect(contract).toMatch(/self\.storage\.client_authorization_key_commitment\s*\.write\(client_authorization_key_commitment\)/);
        expect(contract).toMatch(/self\.storage\.session_receipt_key_commitment\s*\.write\(session_receipt_key_commitment\)/);

        expect(utils).toContain('computeClientAuthorizationKeyCommitment');
        expect(utils).toContain('computeSessionReceiptKeyCommitment');
        expect(utils).toContain('clientAuthorizationKeyCommitment: Fr');
        expect(utils).toContain('sessionReceiptKeyCommitment: Fr');
    });

    test('device registration binds operator to private-call sender', () => {
        const registry = readFileSync(REGISTRY_SOURCE, 'utf-8');
        const tests = readFileSync(DEVICE_REGISTRY_TEST_SOURCE, 'utf-8');
        const bootstrap = readFileSync(DISTRIBUTED_BOOTSTRAP_SOURCE, 'utf-8');
        const completeRegistration = readFileSync(
            DISTRIBUTED_COMPLETE_REGISTRATION_SOURCE,
            'utf-8',
        );
        const registerDevice = functionBlock(registry, 'fn register_device');

        expect(registerDevice).toContain('let caller = self.msg_sender()');
        expect(registerDevice).toContain('assert(operator == caller, "R3: operator must equal caller")');
        expect(registerDevice.indexOf('assert(operator == caller'))
            .toBeLessThan(registerDevice.indexOf('self.storage.availability_notes'));

        expect(tests).toContain('P0c-3: rejects registration when operator is not the caller');
        expect(tests).toContain('wallet.createSchnorrAccount');
        expect(tests).toContain('wrongOperator');
        expect(tests).toContain('R3: operator must equal caller');
        expect(tests).toContain(').send(sendOpts)');

        expect(bootstrap).toContain('sendOpts');
        expect(bootstrap).not.toContain('.register_device(');

        const utils = readFileSync(UTILS_SOURCE, 'utf-8');
        expect(utils).toContain(
            'setupRegistryWithDevice: sendOpts.from is required for caller-bound registration',
        );
        expect(utils).toContain(
            'setupRegistryWithDevice: owner must match sendOpts.from for caller-bound registration',
        );

        expect(completeRegistration).toContain('.register_device(');
        expect(completeRegistration).toContain('cellAddress,');
        expect(completeRegistration).toContain('sendWithTxMeasurement({');
        expect(completeRegistration).toContain('sendOpts,');
        expect(completeRegistration).not.toContain('cell_secret_salt');
    });
});

function readContractSource(): string {
    return readFileSync(CONTRACT_SOURCE, 'utf-8');
}

function countMatches(source: string, pattern: RegExp): number {
    return [...source.matchAll(pattern)].length;
}

function functionBlock(source: string, marker: string): string {
    const start = source.indexOf(marker);
    expect(start).toBeGreaterThanOrEqual(0);
    const next = source.indexOf('\n    fn ', start + marker.length);
    return source.slice(start, next === -1 ? undefined : next);
}
