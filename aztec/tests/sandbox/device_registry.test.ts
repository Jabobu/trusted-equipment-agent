import { checkRegistrationEffect } from './registration_effect.js';
import { describe, expect, test, beforeAll, afterAll } from 'vitest';
import type { FieldLike } from '@aztec-labs/aztec.js/abi';
import { NO_FROM } from '@aztec-labs/aztec.js/account';
import { TxExecutionResult } from '@aztec-labs/aztec.js/tx';
import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { Fq, Fr } from '@aztec-labs/aztec.js/fields';
import { createAztecNodeClient } from '@aztec-labs/aztec.js/node';
import { SponsoredFeePaymentMethod } from '@aztec-labs/aztec.js/fee';
import { EmbeddedWallet } from '@aztec-labs/wallets/embedded';
import { DeviceRegistryContract } from '../../registry_contract/artifacts/DeviceRegistry.js';
import {
    createTestWallet,
    generateSyntheticAddressBoundDeviceRegProof,
    setupRegistryWithDevice,
} from '../../scripts/lib/utils.js';
import { hashVK, poseidon2Hash, cleanup as cleanupBB } from '../../scripts/lib/vk_whitelist_tree.js';
import { RegistryIndexer, verifyMerkleProof } from '../../scripts/registry_indexer.js';
import { readFileSync } from 'node:fs';
import { sha256Bytes } from '../../scripts/lib/platform_attestation.js';

const NODE_URL = process.env.AZTEC_NODE_URL ?? 'http://localhost:8080';
const TEST_TIMEOUT = 600_000; // 10 minutes

const REGISTRY_TREE_DEPTH = 8;
const REGISTRY_STORAGE_SLOTS = {
    deviceLeaf: Number(DeviceRegistryContract.storage.device_leaf.slot.toBigInt()),
    registryRoot: Number(DeviceRegistryContract.storage.registry_root.slot.toBigInt()),
    deviceCount: Number(DeviceRegistryContract.storage.device_count.slot.toBigInt()),
};

async function buildRegistryRoot(leaves: Fr[], depth = REGISTRY_TREE_DEPTH) {
    const capacity = 2 ** depth;
    const padded = [...leaves];
    while (padded.length < capacity) {
        padded.push(Fr.ZERO);
    }

    let layer = padded;
    while (layer.length > 1) {
        const next: Fr[] = [];
        for (let i = 0; i < layer.length; i += 2) {
            next.push(await poseidon2Hash([layer[i], layer[i + 1]]));
        }
        layer = next;
    }

    return layer[0];
}

describe('DeviceRegistry', () => {
    let wallet: EmbeddedWallet;
    let ownerAddress: AztecAddress;
    let sendOpts: { from: AztecAddress; fee: { paymentMethod: SponsoredFeePaymentMethod } };

    // Atomic secure-commitment registration fixture (8 public inputs).
    let bundleJson: any;
    let proofData: any;
    let cert: any;
    let admissionAuthorityKeyHash: Fr;
    let deviceRegVkHash: Fr;
    let hardwareProfileId: Fr;
    let firmwareProfileId: Fr;
    let attestationProfileId: Fr;
    let verificationPolicyId: Fr;
    let admissionProfileCommitment: Fr;
    // Cached deconstructions of the v0 proof public-output slots so the
    // happy-path and witness-mirror tests do not have to recompute them.
    let registeredCellLeafField: Fr;
    let registrationNullifierField: Fr;
    let cellCommitment: Fr;
    let chainContext: Fr;

    // Contract
    let registry: DeviceRegistryContract;

    beforeAll(async () => {
        bundleJson = JSON.parse(readFileSync('data/test_device_bundle.json', 'utf-8'));
        cert = {
            hardware_profile_id: bundleJson.hardwareProfileId,
            firmware_profile_id: bundleJson.firmwareProfileId,
            attestation_profile_id: bundleJson.attestationProfileId,
            verification_policy_id: bundleJson.verificationPolicyId,
        };
        proofData = bundleJson.deviceRegProof;

        if (proofData.publicInputs.length !== 8) {
            throw new Error(
                `atomic device_reg proof must emit 8 public inputs ` +
                `(registered_cell_leaf, registration_nullifier, admission_authority_key_hash, ` +
                `admission_profile_commitment, cell_commitment, chain_context, ` +
                `registry_address, cell_operator_address); got ${proofData.publicInputs.length}.`,
            );
        }

        registeredCellLeafField = Fr.fromString(proofData.publicInputs[0]);
        registrationNullifierField = Fr.fromString(proofData.publicInputs[1]);
        admissionAuthorityKeyHash = Fr.fromString(proofData.publicInputs[2]);
        admissionProfileCommitment = Fr.fromString(proofData.publicInputs[3]);
        cellCommitment = Fr.fromString(proofData.publicInputs[4]);
        chainContext = Fr.fromString(proofData.publicInputs[5]);
        hardwareProfileId = Fr.fromString(cert.hardware_profile_id);
        firmwareProfileId = Fr.fromString(cert.firmware_profile_id);
        attestationProfileId = Fr.fromString(cert.attestation_profile_id);
        verificationPolicyId = Fr.fromString(cert.verification_policy_id);
        expect(Fr.fromString(bundleJson.admissionAuthorityKeyHash).equals(admissionAuthorityKeyHash))
            .toBe(true);

        // Compute device_reg VK hash (poseidon2, matches contract)
        const vkFields = proofData.vkAsFields.map((f: string) => Fr.fromString(f));
        deviceRegVkHash = await hashVK(vkFields);

        // Setup wallet
        console.log(`Connecting to Aztec node at ${NODE_URL}`);
        const result = await createTestWallet(NODE_URL);
        wallet = result.wallet;
        ownerAddress = result.address;
        sendOpts = result.sendOpts;

        console.log(`Account deployed: ${result.address}`);
    }, TEST_TIMEOUT);

    afterAll(async () => {
        await cleanupBB();
        if (wallet) {
            await wallet.stop();
        }
    });

    // --- Deploy ---

    test('should deploy DeviceRegistry with the atomic authority and policy metadata', async () => {
        const { contract } = await DeviceRegistryContract.deploy(
            wallet,
            admissionAuthorityKeyHash as unknown as FieldLike,
            deviceRegVkHash as unknown as FieldLike,
            hardwareProfileId as unknown as FieldLike,
            firmwareProfileId as unknown as FieldLike,
            attestationProfileId as unknown as FieldLike,
            verificationPolicyId as unknown as FieldLike,
            chainContext as unknown as FieldLike,
        ).send(sendOpts);
        registry = contract;

        expect(registry.address).toBeDefined();
        expect(registry.address.toString()).not.toBe('');
        console.log(`Registry deployed: ${registry.address}`);

        // Verify constructor set the frozen atomic authority hash and V1 identity.
        const { result: storedHash } = await registry.methods
            .get_admission_authority_key_hash()
            .simulate({ from: sendOpts.from });
        expect(storedHash).toBe(admissionAuthorityKeyHash.toBigInt());
        const expectedAuthorityId = Fr.fromBufferReduce(sha256Bytes(Buffer.concat([
            Buffer.from('MFG_REGISTRATION_AUTHORITY_V1', 'ascii'),
            admissionAuthorityKeyHash.toBuffer(),
        ])));
        const { result: storedAuthorityId } = await registry.methods
            .get_registration_authority_id()
            .simulate({ from: sendOpts.from });
        expect(storedAuthorityId).toBe(expectedAuthorityId.toBigInt());

        // Verify constructor set the VK hash
        const { result: storedVkHash } = await registry.methods
            .get_device_reg_vk_hash()
            .simulate({ from: sendOpts.from });
        expect(storedVkHash).toBe(deviceRegVkHash.toBigInt());

        // Verify initial device count is 0
        const { result: count } = await registry.methods
            .get_device_count()
            .simulate({ from: sendOpts.from });
        expect(count).toBe(0n);

        const expectedEmptyRoot = await buildRegistryRoot([]);
        const { result: emptyRoot } = await registry.methods
            .get_registry_root()
            .simulate({ from: sendOpts.from });
        expect(emptyRoot).toBe(expectedEmptyRoot.toBigInt());

        console.log(`Admission-authority key hash: ${storedHash}`);
        console.log(`VK hash: ${storedVkHash}`);
        console.log(`Empty registry root: ${emptyRoot}`);
    }, TEST_TIMEOUT);

    // --- Register device ---

    test('should register device with valid Admission Objects v0 proof', async () => {
        proofData = await generateSyntheticAddressBoundDeviceRegProof(
            bundleJson,
            chainContext,
            registry.address.toField(),
            ownerAddress.toField(),
        );
        const vk = proofData.vkAsFields as unknown as FieldLike[];
        const proof = proofData.proofAsFields as unknown as FieldLike[];
        const publicInputs = proofData.publicInputs as unknown as FieldLike[];

        const { receipt: tx } = await registry.methods
            .register_device(
                vk, proof, publicInputs,
                ownerAddress,
            )
            .send(sendOpts);
        expect(tx.executionResult).toBe(TxExecutionResult.SUCCESS);

        const node = createAztecNodeClient(NODE_URL);
        const indexedEffect = await node.getTxEffect(tx.txHash);
        expect(indexedEffect).toBeDefined();
        const effect = indexedEffect!.data;
        const effectBytes = effect.toBuffer();
        const proofFields = proofData.publicInputs.map((value: string) => Fr.fromString(value));
        const privacyReport = {
            txHash: tx.txHash.toString(),
            blockNumber: Number(indexedEffect!.l2BlockNumber),
            txIndexInBlock: indexedEffect!.txIndexInBlock,
            ...checkRegistrationEffect(effectBytes, ownerAddress.toField(), proofFields),
            noteHashCount: effect.noteHashes.length,
            nullifierCount: effect.nullifiers.length,
            publicDataWriteCount: effect.publicDataWrites.length,
            privateLogCount: effect.privateLogs.length,
            publicLogCount: effect.publicLogs.length,
            contractClassLogCount: effect.contractClassLogs.length,
        };
        console.log(`TASK23B3_PRIVACY_INSPECTION ${JSON.stringify(privacyReport)}`);
        expect(privacyReport.operatorExactBytesPresentInPublicTxEffect).toBe(false);
        expect(privacyReport.cellCommitmentExactBytesPresentInPublicTxEffect).toBe(false);
        expect(privacyReport.proofPublicInputExactBytesPresentInPublicTxEffect[7]).toBe(false);

        console.log('Device registered successfully');
    }, TEST_TIMEOUT);

    test('P0c-3: rejects registration when operator is not the caller', async () => {
        const { contract: callerBoundRegistry } = await DeviceRegistryContract.deploy(
            wallet,
            admissionAuthorityKeyHash as unknown as FieldLike,
            deviceRegVkHash as unknown as FieldLike,
            hardwareProfileId as unknown as FieldLike,
            firmwareProfileId as unknown as FieldLike,
            attestationProfileId as unknown as FieldLike,
            verificationPolicyId as unknown as FieldLike,
            chainContext as unknown as FieldLike,
        ).send(sendOpts);
        const callerBoundProof = await generateSyntheticAddressBoundDeviceRegProof(
            bundleJson,
            chainContext,
            callerBoundRegistry.address.toField(),
            ownerAddress.toField(),
        );
        const wrongOperatorAccount = await wallet.createSchnorrAccount(
            Fr.random(),
            Fr.random(),
            Fq.random(),
        );
        const wrongOperatorDeploy = await wrongOperatorAccount.getDeployMethod();
        await wrongOperatorDeploy.send({
            from: NO_FROM,
            fee: sendOpts.fee,
        });
        const wrongOperatorItem = (await wallet.getAccounts())
            .find((account: any) => !account.item.equals(ownerAddress));
        if (wrongOperatorItem === undefined) {
            throw new Error('failed to create wrong-operator account');
        }
        const wrongOperator: AztecAddress = wrongOperatorItem.item;
        expect(wrongOperator.toString()).not.toBe(ownerAddress.toString());

        await expect(
            callerBoundRegistry.methods
                .register_device(
                    callerBoundProof.vkAsFields as unknown as FieldLike[],
                    callerBoundProof.proofAsFields as unknown as FieldLike[],
                    callerBoundProof.publicInputs as unknown as FieldLike[],
                    wrongOperator,
                )
                .send(sendOpts),
        ).rejects.toThrow(/R3: operator must equal caller/);

        console.log('Mismatched registration operator/caller correctly rejected');
    }, TEST_TIMEOUT);

    // --- Verify on-chain state via the witness indexer ---
    //
    // Admission Objects v0: plaintext per-device storage maps
    // (`device_id`, `device_ta_measurement`) are retired. The honest path
    // for "this cell is registered under this static admission tuple" is now:
    // take the `registered_cell_leaf` directly from the proof's public outputs
    // (wire/storage alias: `device_leaf`) and verify membership
    // under the on-chain `registry_root` via the indexer mirror. The
    // mirror is built from `registry_root` + per-slot reads of the
    // non-plaintext `device_leaf[i] == registered_cell_leaf[i]` map.

    test('proof-emitted registered_cell_leaf is mirrored under the on-chain registry_root', async () => {
        const node = await createAztecNodeClient(NODE_URL);
        const indexer = await RegistryIndexer.attach(node, registry.address, {
            verbose: false,
            storageSlots: REGISTRY_STORAGE_SLOTS,
        });
        await indexer.syncOnce();

        // The proof's public_inputs[0] is the registered_cell_leaf the contract
        // appended under the compatibility `device_leaf` storage map.
        const proof = await indexer.getMerkleProof(registeredCellLeafField);
        const ok = await verifyMerkleProof(
            registeredCellLeafField,
            proof.path,
            proof.indexBits,
            proof.root,
        );
        expect(ok).toBe(true);

        const { result: onchainRoot } = await registry.methods
            .get_registry_root()
            .simulate({ from: sendOpts.from });
        expect(proof.root.toBigInt()).toBe(onchainRoot);

        console.log(`registered_cell_leaf (from proof public_inputs[0]): ${registeredCellLeafField.toString()}`);
    }, TEST_TIMEOUT);

    test('device_count reflects the single registration', async () => {
        const { result: count } = await registry.methods
            .get_device_count()
            .simulate({ from: sendOpts.from });
        expect(count).toBe(1n);
    }, TEST_TIMEOUT);

    test('registry_root + indexer mirror agree on the leaf at index 0', async () => {
        const expectedRoot = await buildRegistryRoot([registeredCellLeafField]);

        const node = await createAztecNodeClient(NODE_URL);
        const indexer = await RegistryIndexer.attach(node, registry.address, {
            verbose: false,
            storageSlots: REGISTRY_STORAGE_SLOTS,
        });
        await indexer.syncOnce();
        expect(indexer.getLeafCount()).toBe(1);
        const mirroredRoot = indexer.getRoot();

        const { result: storedRoot } = await registry.methods
            .get_registry_root()
            .simulate({ from: sendOpts.from });
        expect(storedRoot).toBe(expectedRoot.toBigInt());
        expect(mirroredRoot.toBigInt()).toBe(expectedRoot.toBigInt());

        const proof = await indexer.getMerkleProof(registeredCellLeafField);
        const ok = await verifyMerkleProof(
            registeredCellLeafField,
            proof.path,
            proof.indexBits,
            proof.root,
        );
        expect(ok).toBe(true);

        console.log(`Indexer mirrored root: ${mirroredRoot.toString()}`);
        console.log(`On-chain registry root: ${storedRoot}`);
    }, TEST_TIMEOUT);

    test('a fabricated registered_cell_leaf does not appear in the mirror (negative)', async () => {
        const node = await createAztecNodeClient(NODE_URL);
        const indexer = await RegistryIndexer.attach(node, registry.address, {
            verbose: false,
            storageSlots: REGISTRY_STORAGE_SLOTS,
        });
        await indexer.syncOnce();

        const ghostLeaf = await poseidon2Hash([Fr.random(), Fr.random(), Fr.random(), Fr.random()]);
        await expect(indexer.getMerkleProof(ghostLeaf)).rejects.toThrow(/not in mirror/);
    }, TEST_TIMEOUT);

    test('R2 duplicate suppression: same registration_nullifier rejected', async () => {
        // Replay the exact same proof (same registration_nullifier).
        // R2: rejection comes from `registration_nullifier_seen[..] != 0`,
        // not from a plaintext legacy-identity map check.
        await expect(
            registry.methods
                .register_device(
                    proofData.vkAsFields as unknown as FieldLike[],
                    proofData.proofAsFields as unknown as FieldLike[],
                    proofData.publicInputs as unknown as FieldLike[],
                    ownerAddress,
                )
                .send(sendOpts),
        ).rejects.toThrow();

        // The duplicate was rejected; surface the registration_nullifier in
        // the test log so a triage operator can grep for it.
        console.log(
            `Duplicate registration correctly rejected ` +
            `(registration_nullifier=${registrationNullifierField.toString().slice(0, 18)}...)`,
        );
    }, TEST_TIMEOUT);

    // --- Negative: wrong admission-authority hash ---

    test('should reject registration with wrong admission-authority hash', async () => {
        const wrongAuthorityHash = Fr.random();
        const { contract: wrongRegistry } = await DeviceRegistryContract.deploy(
            wallet,
            wrongAuthorityHash as unknown as FieldLike,
            deviceRegVkHash as unknown as FieldLike,
            hardwareProfileId as unknown as FieldLike,
            firmwareProfileId as unknown as FieldLike,
            attestationProfileId as unknown as FieldLike,
            verificationPolicyId as unknown as FieldLike,
            chainContext as unknown as FieldLike,
        ).send(sendOpts);
        const wrongAuthorityProof = await generateSyntheticAddressBoundDeviceRegProof(
            bundleJson,
            chainContext,
            wrongRegistry.address.toField(),
            ownerAddress.toField(),
        );

        // Proof authority hash will not match the constructor authority hash.
        await expect(
            wrongRegistry.methods
                .register_device(
                    wrongAuthorityProof.vkAsFields as unknown as FieldLike[],
                    wrongAuthorityProof.proofAsFields as unknown as FieldLike[],
                    wrongAuthorityProof.publicInputs as unknown as FieldLike[],
                    ownerAddress,
                )
                .send(sendOpts),
        ).rejects.toThrow();

        console.log('Wrong admission-authority hash correctly rejected');
    }, TEST_TIMEOUT);

    // --- Negative: wrong VK (the soundness fix) ---

    test('should reject registration with unauthorized VK', async () => {
        // Deploy a registry with the correct authority hash but a wrong VK hash.
        const wrongVkHash = Fr.random();
        const { contract: wrongVkRegistry } = await DeviceRegistryContract.deploy(
            wallet,
            admissionAuthorityKeyHash as unknown as FieldLike,
            wrongVkHash as unknown as FieldLike,
            hardwareProfileId as unknown as FieldLike,
            firmwareProfileId as unknown as FieldLike,
            attestationProfileId as unknown as FieldLike,
            verificationPolicyId as unknown as FieldLike,
            chainContext as unknown as FieldLike,
        ).send(sendOpts);

        // The proof's VK won't match the pinned VK hash
        await expect(
            wrongVkRegistry.methods
                .register_device(
                    proofData.vkAsFields as unknown as FieldLike[],
                    proofData.proofAsFields as unknown as FieldLike[],
                    proofData.publicInputs as unknown as FieldLike[],
                    ownerAddress,
                )
                .send(sendOpts),
        ).rejects.toThrow();

        console.log('Unauthorized VK correctly rejected');
    }, TEST_TIMEOUT);

    // -----------------------------------------------------------------------
    // AvailabilityNote + occupy_for_open (B8-priv Phase 1)
    //
    // These tests use a fresh registry + fresh registration so occupy state
    // is independent from the earlier suite. Ordered: negative O1/O2 run
    // first (they revert before consuming the note), then the happy path
    // consumes the AVAILABLE note, then a final O3 test against the
    // OCCUPIED successor.
    // -----------------------------------------------------------------------

    describe('AvailabilityNote + occupy_for_open', () => {
        let availRegistry: DeviceRegistryContract;
        let cellCommitment: Fr;

        beforeAll(async () => {
            const registration = await setupRegistryWithDevice({
                DeviceRegistryContract,
                wallet,
                sendOpts,
                bundle: bundleJson,
                owner: ownerAddress,
            });
            availRegistry = registration.registry;
            cellCommitment = registration.cellCommitment;
            console.log(`cell_commitment: ${cellCommitment.toString()}`);
        }, TEST_TIMEOUT);

        // O1: wrong cell_commitment => no AvailabilityNote matches => revert.
        test('O1: rejects occupy_for_open with wrong cell_commitment', async () => {
            const wrongCell = Fr.random();
            await expect(
                availRegistry.methods
                    .occupy_for_open(
                        wrongCell as unknown as FieldLike,
                        new Fr(0) as unknown as FieldLike,
                        Fr.random() as unknown as FieldLike,
                    )
                    .send(sendOpts),
            ).rejects.toThrow();
            console.log('O1: wrong cell_commitment correctly rejected');
        }, TEST_TIMEOUT);

        // O2: correct cell but stale epoch => revert.
        // The select filter finds the AVAILABLE note; the manual epoch assert fails.
        test('O2: rejects occupy_for_open with stale availability_epoch_snapshot', async () => {
            await expect(
                availRegistry.methods
                    .occupy_for_open(
                        cellCommitment as unknown as FieldLike,
                        new Fr(99) as unknown as FieldLike,
                        Fr.random() as unknown as FieldLike,
                    )
                    .send(sendOpts),
            ).rejects.toThrow();
            console.log('O2: stale epoch correctly rejected');
        }, TEST_TIMEOUT);

        // Happy path: consumes AVAILABLE note, mints OCCUPIED successor at epoch+1,
        // emits partial-open nullifier. Proves O5/O6/O7 positive side.
        test('occupy_for_open happy path succeeds with correct cell + epoch', async () => {
            const dealTermsCommitment = Fr.random();
            const { receipt: tx } = await availRegistry.methods
                .occupy_for_open(
                    cellCommitment as unknown as FieldLike,
                    new Fr(0) as unknown as FieldLike,
                    dealTermsCommitment as unknown as FieldLike,
                )
                .send(sendOpts);
            expect(tx.executionResult).toBe(TxExecutionResult.SUCCESS);
            console.log(
                `occupy_for_open succeeded; partial-open handle for deal=${dealTermsCommitment.toString().slice(0, 20)}...`,
            );
        }, TEST_TIMEOUT);

        // O3: second occupy against the OCCUPIED successor (cell=same, epoch=1).
        // The select returns the OCCUPIED successor; the mode assert fails.
        // This also covers the "duplicate occupy attempt" scenario (O4 current_deal != 0
        // is structurally unreachable on an AVAILABLE note via honest contract paths,
        // so it is a defensive check rather than a test-hittable one).
        test('O3: rejects re-occupy of an OCCUPIED cell', async () => {
            await expect(
                availRegistry.methods
                    .occupy_for_open(
                        cellCommitment as unknown as FieldLike,
                        new Fr(1) as unknown as FieldLike,
                        Fr.random() as unknown as FieldLike,
                    )
                    .send(sendOpts),
            ).rejects.toThrow();
            console.log('O3: OCCUPIED cell re-occupy correctly rejected');
        }, TEST_TIMEOUT);

        // O7 note: true same-transaction partial-open-nullifier collision needs
        // a harness contract that calls occupy_for_open twice in one private
        // execution. Across transactions the second call fails at O1 (the
        // AVAILABLE note is already nullified) rather than via a duplicate
        // partial-open nullifier. Deferred to B9 integration (where
        // ManufacturingChannel.accept_and_open_channel is the natural
        // same-tx consumer to exercise this path end-to-end).
        //
        // O8 (leaked handle past tx boundary) is structurally satisfied:
        // PartialOpenHandle is a plain return struct, not a persisted note.
    });
});
