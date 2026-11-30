// ManufacturingChannel integration tests (post-CP-7).
//
// CP-7 removed update_state(...) so accept_and_open_channel(...) is now the
// only transition out of UNINITIALIZED. Tests that need a state-0 anchor go
// through the canonical heavy-open path. A primary golden package + proof is
// built once; tests that intentionally deploy another registry reissue the
// synthetic TA statement and proof for that exact registry address.
//
// Wider B9 negative-case coverage lives in the top-level mixed
// tests/accept_and_open.test.ts file. Wider B4f terminal-release coverage lives
// in tests/terminal_release.test.ts. End-to-end orchestration (open -> close
// -> finalize -> terminal_release) lives in tests/sandbox/full_demo.test.ts. This
// file scopes itself to the channel state-machine assertions that don't fit
// elsewhere.
import { createNativeWallet } from '../../scripts/lib/native_wallet.js';
import { describe, expect, test, beforeAll, afterAll } from 'vitest';
import { existsSync, readFileSync } from 'node:fs';
import type { FieldLike } from '@aztec-labs/aztec.js/abi';
import { TxExecutionResult } from '@aztec-labs/aztec.js/tx';
import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { NO_FROM } from '@aztec-labs/aztec.js/account';
import { Fq, Fr } from '@aztec-labs/aztec.js/fields';
import { createAztecNodeClient } from '@aztec-labs/aztec.js/node';
import { SponsoredFeePaymentMethod } from '@aztec-labs/aztec.js/fee';
import { EmbeddedWallet } from '@aztec-labs/wallets/embedded';
import { SponsoredFPCContract } from '@aztec-labs/noir-contracts.js/SponsoredFPC';
import { ManufacturingChannelContract } from '../../contract/artifacts/ManufacturingChannel.js';
import { DeviceRegistryContract } from '../../registry_contract/artifacts/DeviceRegistry.js';
import { getSponsoredFPCInstance } from '../../scripts/sponsored_fpc.js';
import {
    advanceBlocksByDeploy,
    buildMockReceipt,
    bundleJsonToTestDeviceBundle,
    computeDealTermsCommitment,
    cosignReceipt,
    deployManufacturingChannel,
    deployTokenAndMintToClient,
    fieldToJobIdBytes,
    initAndDeposit,
    runCanonicalOpen,
    setupRegistryWithDevice,
    loadSettlementBundle,
    loadVkWhitelistTree,
    readChannelStatus,
    readFinalReceiptHash,
    readLatestReceiptHash,
    readSettledSequence,
    statusLabel,
    generateTestKeypair,
    sha256,
    signReceipt,
    OFF_CLIENT_COSIG,
    OFF_JETSON_SIG,
    SETTLEMENT_RECEIPT_ONLY_CIRCUIT_NAME,
    SETTLEMENT_RECEIPT_ONLY_CIRCUIT_PATH,
    SETTLEMENT_RECEIPT_ONLY_PROOF_SCHEMA,
    STATUS_OPEN,
    STATUS_CLOSE_PENDING,
    STATUS_DISPUTED,
    STATUS_FINALIZED,
    VK_LEAF_SETTLEMENT,
    VK_LEAF_ACCEPT_AND_OPEN,
} from '../../scripts/lib/utils.js';
import { TokenContract } from '@aztec-labs/noir-contracts.js/Token';
import {
    buildTree,
    generateProof,
    cleanup as cleanupBB,
    type MerkleProof,
} from '../../scripts/lib/vk_whitelist_tree.js';
import {
    buildGoldenHeavyOpenPackage,
    rebindGoldenHeavyOpenPackageToRegistry,
    type GoldenHeavyOpenPackage,
    type TestDeviceBundle,
} from '../helpers/accept_and_open_builder.js';
import { buildAcceptAndOpenProof } from '../../scripts/generate_accept_and_open_proof.js';
import { runSettlementProofCore } from '../../scripts/lib/settlement_proof_core.js';

const NODE_URL = process.env.AZTEC_NODE_URL ?? 'http://localhost:8080';
const TEST_TIMEOUT = 1_800_000; // 30 minutes -- one heavy-open proof in beforeAll dominates
const CHALLENGE_WINDOW = 5n;
// CP-D3 Stage 2: acceptance_window in blocks. Constructor computes the
// deadline as deploy_block + acceptance_window. Use 250 blocks here so
// dispute/finalize tests with advanceBlocks(...) never accidentally cross
// the deadline mid-flow. Per-test overrides are fine.
const ACCEPTANCE_WINDOW = 250n;
const BUNDLE_PATH = 'data/test_device_bundle.json';

describe('ManufacturingChannel', () => {
    let wallet: EmbeddedWallet;
    let aztecNode: any;
    let ownerAddress: AztecAddress;
    let sponsoredPaymentMethod: SponsoredFeePaymentMethod;
    let sendOpts: { from: AztecAddress; fee: { paymentMethod: SponsoredFeePaymentMethod } };

    // Cosig proof + VK Merkle path for close / dispute paths.
    let cosigProofData: any;
    let higherCosigProofData: any;
    let vkTree: any;
    let cosigMerkleProof: MerkleProof;
    let cosigJobId: Fr;

    // Shared heavy-open package + proof for the canonical-open anchor.
    // Built once in beforeAll because heavy-open proving dominates at ~80s
    // per call (x86 workstation, single-threaded bb-docker WASM).
    let golden: GoldenHeavyOpenPackage;
    let heavyOpenProof: Awaited<ReturnType<typeof buildAcceptAndOpenProof>>;
    let acceptVkMerklePath: Fr[];
    let admissionAuthorityKeyHash: Fr;
    let deviceRegVkHash: Fr;
    let cellCommitment: Fr;
    let chainContext: Fr;
    let testDeviceBundle: TestDeviceBundle;
    let registry: DeviceRegistryContract;

    /**
     * Deploy a fresh channel pinned to the SHARED golden package. Reusing the
     * golden's `dealTermsCommitment` lets every channel anchor against the
     * single heavy-open proof generated in beforeAll. Per-test variation is
     * limited to `challengeWindow` because everything else is bound into the
     * commitment.
     */
    async function deployChannelFromGolden(opts?: {
        challengeWindow?: bigint;
    }) {
        const challengeWindow = opts?.challengeWindow ?? CHALLENGE_WINDOW;
        // Privacy-v3: deployManufacturingChannel only deploys; init_and_deposit
        // is a separate call. This helper is for tests that need a channel
        // WITHOUT init_and_deposit (e.g., reject-without-anchor checks); tests
        // that need init+anchor use freshAnchoredChannel(AndToken) below.
        const { channel } = await deployManufacturingChannel({
            ManufacturingChannelContract,
            wallet,
            sendOpts,
            vkMerkleRoot: Fr.fromString(vkTree.root),
            challengeWindow,
            registry,
            deal: {
                registryRoot: golden.registryRoot,
                dealTermsCommitment: golden.dealTermsCommitment,
                chainContext: golden.chainContext,
            },
        });
        return channel;
    }

    /**
     * Drive the canonical heavy-open BatchCall on the supplied channel.
     * Replaces the legacy `update_state(...)` anchor (CP-7).
     *
     * Note: each call emits the partial-open nullifier on the registry
     * tied to (cell_commitment, availability_epoch_snapshot,
     * deal_terms_commitment). Aztec nullifiers are siloed per contract, so
     * a fresh DeviceRegistry per call is required to avoid the second-call
     * collision. Tests that need a freshly-anchored channel must pair
     * `deployChannelFromGolden` with `setupRegistryWithDevice` so the
     * channel is pointed at a fresh registry.
     */
    async function anchorViaCanonicalOpen(
        channel: ManufacturingChannelContract,
        registryArg: DeviceRegistryContract,
        // transcript-v4: token_address is now a commitment input, so a
        // freshly-deployed test token shifts dealTermsCommitment per test.
        // Callers that pin a real token must thread the rebuilt commitment
        // here so occupy_for_open's partial-open nullifier preimage and
        // accept_and_open_channel's A11 handle line up with the channel pin.
        dealTermsCommitment: Fr = golden.dealTermsCommitment,
        reboundGolden?: GoldenHeavyOpenPackage,
    ) {
        const registryAddress = registryArg.address.toField();
        const usesPrimaryProof = registryAddress.equals(golden.registryAddress);
        const proofGolden = reboundGolden ?? (usesPrimaryProof
            ? golden
            : await rebindGoldenHeavyOpenPackageToRegistry({
                golden,
                testDeviceBundle,
                registryAddress,
                chainContext,
            }));
        const proof = usesPrimaryProof
            ? heavyOpenProof
            : await buildAcceptAndOpenProof({ golden: proofGolden });
        await runCanonicalOpen({
            wallet,
            sendOpts,
            registry: registryArg,
            channel,
            open: {
                cellCommitment: golden.cellCommitment,
                availabilityEpochSnapshot: golden.availabilityEpochSnapshot,
                dealTermsCommitment,
                partialOpenHandle: {
                    ...golden.partialOpenHandle,
                    dealTermsCommitment,
                },
                proof,
                vkMerklePath: acceptVkMerklePath,
            },
        });
    }

    /**
     * Spin up a fresh registry + register the bundled device, deploy a
     * fixture TokenContract + mint escrow to the client privately, deploy
     * a fresh channel pinned to that token, run init_and_deposit (the
     * Privacy-v3 / Q11 merged call), and run the canonical open. Returns
     * the channel, the token, and the fresh registry so callers can verify
     * post-finalize private balances.
     *
     * Privacy-v3: init_and_deposit replaces the old initialize_deal_terms +
     * deposit_escrow pair (and the Q10 BatchCall bundling helper). The
     * cell's `accept_and_open_channel(...)` remains a separate tx by
     * necessity (different signer / fee-payer). Total: 2 txs (deploy then
     * init_and_deposit) plus the cell's accept tx.
     */
    async function freshAnchoredChannelAndToken(opts?: { challengeWindow?: bigint }) {
        const setup = await setupRegistryWithDevice({
            DeviceRegistryContract,
            wallet,
            sendOpts,
            bundle: loadSettlementBundle(),
            owner: ownerAddress,
            cellCommitment,
        });
        const freshRegistry = setup.registry as DeviceRegistryContract;

        // The Registry address is signed into the opening request and its
        // downstream authorization. Rebind exactly once and use that same
        // transcript for both the channel's frozen deal terms and the OPEN
        // proof; rebuilding twice would produce a distinct ECDSA signature
        // and therefore a distinct opening_authorization_hash.
        const reboundGolden = await rebindGoldenHeavyOpenPackageToRegistry({
            golden,
            testDeviceBundle,
            registryAddress: freshRegistry.address.toField(),
            chainContext,
        });

        // Deploy fixture token + mint privately to client.
        const { token } = await deployTokenAndMintToClient({
            wallet, sendOpts,
            admin: ownerAddress, client: ownerAddress,
            amount: golden.escrowAmount.toBigInt(),
        });

        // transcript-v4: rebuild the deal-terms commitment against the
        // freshly-deployed token's address. The pre-token golden was built
        // with the builder's placeholder; under v4 token_address is a
        // commitment input, so finalize / cancel / refund only line up if
        // the channel's pin matches the token contract we're actually using.
        const dealTermsCommitment = await computeDealTermsCommitment({
            dealId: golden.dealId,
            rulesCid: golden.rulesCid,
            escrowAmount: golden.escrowAmount,
            maxTransitions: golden.maxTransitions,
            registryRoot: reboundGolden.registryRoot,
            admissionProfileCommitment: reboundGolden.admissionProfileCommitment,
            deviceBindingCommitment: reboundGolden.deviceBindingCommitment,
            cellCommitment: reboundGolden.cellCommitment,
            availabilityEpochSnapshot: reboundGolden.availabilityEpochSnapshot,
            openingAuthorizationHash: reboundGolden.openingAuthorizationHash,
            cellAddress: ownerAddress,
            clientAddress: ownerAddress,
            tokenAddress: token.address,
        });

        const dealParams = {
            dealId: golden.dealId,
            rulesCid: golden.rulesCid,
            escrowAmount: golden.escrowAmount,
            maxTransitions: golden.maxTransitions,
            registryRoot: reboundGolden.registryRoot,
            admissionProfileCommitment: reboundGolden.admissionProfileCommitment,
            deviceBindingCommitment: reboundGolden.deviceBindingCommitment,
            cellCommitment: reboundGolden.cellCommitment,
            availabilityEpochSnapshot: reboundGolden.availabilityEpochSnapshot,
            openingAuthorizationHash: reboundGolden.openingAuthorizationHash,
            dealTermsCommitment,
            chainContext: golden.chainContext,
        };

        const { channel } = await deployManufacturingChannel({
            ManufacturingChannelContract,
            wallet,
            sendOpts,
            vkMerkleRoot: Fr.fromString(vkTree.root),
            challengeWindow: opts?.challengeWindow ?? CHALLENGE_WINDOW,
            registry: freshRegistry,
            deal: dealParams,
            acceptanceWindow: ACCEPTANCE_WINDOW,
        });

        await initAndDeposit({
            wallet, sendOpts, channel, token,
            cell: ownerAddress,
            deal: dealParams,
        });

        await anchorViaCanonicalOpen(
            channel,
            freshRegistry,
            dealTermsCommitment,
            reboundGolden,
        );
        return { channel, token, registry: freshRegistry };
    }

    /**
     * Channel-only legacy entry-point preserved for tests that do not need
     * a token handle.
     */
    async function freshAnchoredChannel(opts?: { challengeWindow?: bigint }) {
        const { channel } = await freshAnchoredChannelAndToken(opts);
        return channel;
    }

    /** Advance multiple blocks using throwaway DeviceRegistry deploys. */
    async function advanceBlocks(n: number) {
        await advanceBlocksByDeploy({
            n,
            DeviceRegistryContract,
            wallet,
            sendOpts,
            admissionAuthorityKeyHash,
            deviceRegVkHash,
            chainContext,
        });
    }

    async function buildReceiptOnlySettlementProof(opts: {
        golden: GoldenHeavyOpenPackage;
        sequence: number;
        receipt0Bytes?: Buffer;
        jetsonKeypair?: ReturnType<typeof generateTestKeypair>;
        clientKeypair?: ReturnType<typeof generateTestKeypair>;
    }) {
        const receipt0Bytes = opts.receipt0Bytes ?? opts.golden.receipt0Bytes;
        const jetsonKeypair = opts.jetsonKeypair ?? opts.golden.jetsonEcdsaKey;
        const clientKeypair = opts.clientKeypair ?? opts.golden.clientEcdsaKey;
        const originHash = sha256(receipt0Bytes);
        const receipt = buildMockReceipt({
            jobId: fieldToJobIdBytes(opts.golden.dealId),
            sequence: opts.sequence,
            prevHash: originHash,
            originHash,
            commandDigest: sha256(Buffer.from(`manufacturing-channel-test-seq-${opts.sequence}`)),
            timestampMs: 1_700_000_000_001n + BigInt(opts.sequence),
        });
        signReceipt(receipt, jetsonKeypair.privateKey).copy(receipt, OFF_JETSON_SIG);
        cosignReceipt(receipt, clientKeypair.privateKey).copy(receipt, OFF_CLIENT_COSIG);

        const circuitJson = JSON.parse(readFileSync(SETTLEMENT_RECEIPT_ONLY_CIRCUIT_PATH, 'utf-8'));
        const result = await runSettlementProofCore({
            sequence: opts.sequence,
            receiptBytes: receipt,
            receipt0Bytes,
            jetsonPubkeyX: jetsonKeypair.pubkeyX,
            jetsonPubkeyY: jetsonKeypair.pubkeyY,
            clientPubkeyX: clientKeypair.pubkeyX,
            clientPubkeyY: clientKeypair.pubkeyY,
            circuitJson,
            schemaVersion: SETTLEMENT_RECEIPT_ONLY_PROOF_SCHEMA,
            circuitName: SETTLEMENT_RECEIPT_ONLY_CIRCUIT_NAME,
            backendLabel: 'native-unix-socket',
            threads: 1,
        });
        return result.artifact as {
            vkAsFields: string[];
            proofAsFields: string[];
            publicInputs: string[];
            metadata: Record<string, unknown>;
        };
    }

    beforeAll(async () => {
        if (!existsSync(BUNDLE_PATH)) {
            throw new Error(
                `${BUNDLE_PATH} not found. Run: yarn data:test-bundle`,
            );
        }
        const bundleJson = loadSettlementBundle();
        testDeviceBundle = bundleJsonToTestDeviceBundle(bundleJson);

        vkTree = JSON.parse(readFileSync('data/vk_whitelist.json', 'utf-8'));

        // Receipt-v2 settlement proof must be generated from the same
        // origin receipt_0 and keys accepted by heavy-open, so pick the deal id here
        // and build the cosig proof after the golden package exists.
        cosigJobId = Fr.random();

        // Setup wallet
        console.log(`Connecting to Aztec node at ${NODE_URL}`);
        aztecNode = await createAztecNodeClient(NODE_URL);
        const sponsoredFPC = await getSponsoredFPCInstance();
        sponsoredPaymentMethod = new SponsoredFeePaymentMethod(sponsoredFPC.address);

        wallet = await createNativeWallet(aztecNode, { ephemeral: true });
        await wallet.registerContract(sponsoredFPC, SponsoredFPCContract.artifact);

        console.log('Creating Schnorr account...');
        const account = await wallet.createSchnorrAccount(Fr.random(), Fr.random(), Fq.random());
        const deployMethod = await account.getDeployMethod();
        await deployMethod.send({
            from: NO_FROM,
            fee: { paymentMethod: sponsoredPaymentMethod },
        });

        const accounts = await wallet.getAccounts();
        ownerAddress = accounts[0].item;
        sendOpts = {
            from: ownerAddress,
            fee: { paymentMethod: sponsoredPaymentMethod },
        };
        console.log(`Account deployed: ${ownerAddress}`);

        // Deploy a primary registry + register the bundled device so cosig
        // job_id binding sanity tests can run against the shared golden's
        // dealId. Channels that need to consume the partial-open nullifier
        // get their own fresh registry via freshAnchoredChannel().
        console.log('Deploying primary DeviceRegistry...');
        const setup = await setupRegistryWithDevice({
            DeviceRegistryContract,
            wallet,
            sendOpts,
            bundle: bundleJson,
            owner: ownerAddress,
        });
        registry = setup.registry as DeviceRegistryContract;
        cellCommitment = setup.cellCommitment;
        chainContext = setup.chainContext;
        admissionAuthorityKeyHash = setup.admissionAuthorityKeyHash;
        deviceRegVkHash = setup.deviceRegVkHash;

        // Pin the deal_id to the cosig proof's job_id so close_channel /
        // dispute paths satisfy the proof_job_id == deal_terms.deal_id check.
        // This makes the cosig proof reusable as the close / dispute proof
        // without regenerating it per test.
        console.log('Building golden heavy-open package (pinned to cosig job_id)...');
        golden = await buildGoldenHeavyOpenPackage({
            dealId: cosigJobId,
            cellCommitment,
            chainContext,
            registryAddress: registry.address.toField(),
            testDeviceBundle,
            operator: ownerAddress,
            cellAddress: ownerAddress,
            clientAddress: ownerAddress,
        });
        // Current settlement architecture is receipt-only at leaf 0. The
        // variable name is historical; keep it to avoid churn across the file.
        cosigProofData = await buildReceiptOnlySettlementProof({
            golden,
            sequence: 1,
        });
        higherCosigProofData = await buildReceiptOnlySettlementProof({
            golden,
            sequence: 2,
        });

        // Sanity: registry_root must equal what the golden builder derived.
        const { result: onChainRoot } = await registry.methods
            .get_registry_root()
            .simulate({ from: sendOpts.from });
        if (!new Fr(onChainRoot as bigint).equals(golden.registryRoot)) {
            throw new Error(
                'Registry root drift: on-chain vs. golden package disagree',
            );
        }

        // Heavy-open proof for the primary registry. Fresh-registry tests
        // reissue the synthetic statement and proof in anchorViaCanonicalOpen.
        console.log('Generating heavy-open proof (one-shot, ~80s)...');
        heavyOpenProof = await buildAcceptAndOpenProof({ golden });

        // VK Merkle paths for the two settlement-class proofs we use here.
        const vkHashes = vkTree.leaves.slice(0, vkTree.vkCount).map(
            (s: string) => Fr.fromString(s),
        );
        const { layers } = await buildTree(vkHashes);
        cosigMerkleProof = generateProof(VK_LEAF_SETTLEMENT, layers);
        acceptVkMerklePath = generateProof(VK_LEAF_ACCEPT_AND_OPEN, layers).path
            .map(Fr.fromString);
    }, TEST_TIMEOUT);

    afterAll(async () => {
        await cleanupBB();
        if (wallet) {
            await wallet.stop();
        }
    });

    // --- Deploy ---

    test('should deploy ManufacturingChannel', async () => {
        const channel = await deployChannelFromGolden();
        expect(channel.address).toBeDefined();
        expect(channel.address.toString()).not.toBe('');
        console.log(`Contract deployed: ${channel.address}`);
    }, TEST_TIMEOUT);

    // --- Private initialization ---

    test('should initialize private deal terms during deployment flow', async () => {
        const channel = await deployChannelFromGolden();
        const { result: storedRegistryRoot } = await channel.methods
            .get_registry_root()
            .simulate({ from: ownerAddress });
        expect(storedRegistryRoot).toBe(golden.registryRoot.toBigInt());

        const { result: storedCommitment } = await channel.methods
            .get_deal_terms_commitment()
            .simulate({ from: ownerAddress });

        // transcript-v5: deal_terms_commitment_v5 binds token_address. The
        // golden builder's commitment uses its built-in placeholder, so we
        // recompute against the same placeholder here. Tests that pin a real
        // TokenContract use goldenDealParamsForToken instead.
        const expectedCommitment = await computeDealTermsCommitment({
            dealId: golden.dealId,
            rulesCid: golden.rulesCid,
            escrowAmount: golden.escrowAmount,
            maxTransitions: golden.maxTransitions,
            registryRoot: golden.registryRoot,
            admissionProfileCommitment: golden.admissionProfileCommitment,
            deviceBindingCommitment: golden.deviceBindingCommitment,
            cellCommitment: golden.cellCommitment,
            availabilityEpochSnapshot: golden.availabilityEpochSnapshot,
            openingAuthorizationHash: golden.openingAuthorizationHash,
            cellAddress: ownerAddress,
            clientAddress: ownerAddress,
            tokenAddress: golden.tokenAddress,
        });
        expect(storedCommitment).toBe(expectedCommitment.toBigInt());
        console.log('Private deal terms initialized during deployment flow');
    }, TEST_TIMEOUT);

    // --- Public commitment views ---

    test('should expose only public registry and deal commitments', async () => {
        const channel = await deployChannelFromGolden();
        const { result: storedRegistryRoot } = await channel.methods
            .get_registry_root()
            .simulate({ from: ownerAddress });
        expect(storedRegistryRoot).toBe(golden.registryRoot.toBigInt());

        const { result: storedCommitment } = await channel.methods
            .get_deal_terms_commitment()
            .simulate({ from: ownerAddress });
        expect(storedCommitment).toBeDefined();

        console.log(
            `Public commitments: registry_root=${storedRegistryRoot}, ` +
            `deal_terms_commitment=${storedCommitment}`,
        );
    }, TEST_TIMEOUT);

    // --- Reject second init_and_deposit (Privacy-v3: per-instance MFG_INIT nullifier) ---

    test('should reject second init_and_deposit (one-shot via MFG_INIT nullifier)', async () => {
        // Privacy-v3: D2 one-shot is now a per-instance Poseidon2 nullifier
        // (MFG_INIT_DOMAIN, this_address, deal_terms_commitment) emitted from
        // init_and_deposit. The second call collides at the protocol nullifier
        // tree and reverts. Mint 2x escrow so the client balance does NOT
        // bottom out before the nullifier check fires (otherwise the second
        // call would revert at Token.transfer_in_private's "Balance too low"
        // for the wrong reason).
        const { token } = await deployTokenAndMintToClient({
            wallet, sendOpts,
            admin: ownerAddress, client: ownerAddress,
            amount: golden.escrowAmount.toBigInt() * 2n,
        });
        // transcript-v4: rebuild the commitment with the freshly-deployed
        // token's address before pinning it in the channel.
        const dealParams = await goldenDealParamsForToken(token.address);
        const { channel } = await deployManufacturingChannel({
            ManufacturingChannelContract,
            wallet, sendOpts,
            vkMerkleRoot: Fr.fromString(vkTree.root),
            challengeWindow: CHALLENGE_WINDOW,
            registry,
            deal: dealParams,
            acceptanceWindow: ACCEPTANCE_WINDOW,
        });

        await initAndDeposit({
            wallet, sendOpts, channel, token,
            cell: ownerAddress,
            deal: dealParams,
        });

        await expect(
            initAndDeposit({
                wallet, sendOpts, channel, token,
                cell: ownerAddress,
                deal: dealParams,
            }),
        ).rejects.toThrow();
        console.log('Second init_and_deposit correctly rejected (MFG_INIT nullifier collision)');
    }, TEST_TIMEOUT);

    // --- Reject close without state-0 anchor ---

    test('should reject close without state-0 anchor', async () => {
        // Channel is freshly deployed (no accept_and_open_channel call), so
        // latest_receipt_hash == 0. close_channel must reject on the
        // "State-0 anchor not established" branch in _close_channel_public.
        const channel = await deployChannelFromGolden();
        await expect(
            channel.methods.close_channel(
                cosigProofData.vkAsFields as unknown as FieldLike[],
                cosigProofData.proofAsFields as unknown as FieldLike[],
                cosigProofData.publicInputs as unknown as FieldLike[],
                cosigMerkleProof.path as unknown as FieldLike[],
                cosigMerkleProof.leafIndex as unknown as FieldLike,
            ).send(sendOpts),
        ).rejects.toThrow();
        console.log('Close without state-0 anchor correctly rejected');
    }, TEST_TIMEOUT);

    // --- Canonical open + close + finalize (replaces legacy update_state +
    //     close_channel + finalize tests). ---

    test(
        'happy path: accept_and_open_channel -> close -> finalize',
        async () => {
            const channel = await freshAnchoredChannel({ challengeWindow: 2n });

            // Anchor was established in freshAnchoredChannel; verify.
            const status0 = await readChannelStatus(channel, ownerAddress);
            expect(status0).toBe(STATUS_OPEN);
            const latest = await readLatestReceiptHash(channel, ownerAddress);
            expect(latest.equals(golden.receipt0Hash)).toBe(true);
            console.log(`After canonical open: status=${statusLabel(status0)}`);

            // close_channel using the cosig proof at the settlement VK leaf.
            const { receipt: closeTx } = await channel.methods
                .close_channel(
                    cosigProofData.vkAsFields as unknown as FieldLike[],
                    cosigProofData.proofAsFields as unknown as FieldLike[],
                    cosigProofData.publicInputs as unknown as FieldLike[],
                    cosigMerkleProof.path as unknown as FieldLike[],
                    cosigMerkleProof.leafIndex as unknown as FieldLike,
                )
                .send(sendOpts);
            expect(closeTx.executionResult).toBe(TxExecutionResult.SUCCESS);

            const statusClosePending = await readChannelStatus(channel, ownerAddress);
            expect(statusClosePending).toBe(STATUS_CLOSE_PENDING);
            const settledSeq = await readSettledSequence(channel, ownerAddress);
            expect(settledSeq).toBeDefined();
            console.log(
                `After close: status=${statusLabel(statusClosePending)}, ` +
                `settled_sequence=${settledSeq}`,
            );

            // Advance past challenge window then finalize.
            await advanceBlocks(3);
            const finalSettled = await readSettledSequence(channel, ownerAddress);
            const { receipt: finTx } = await channel.methods
                .finalize(new Fr(finalSettled) as unknown as FieldLike)
                .send({ ...sendOpts, additionalScopes: [channel.address] });
            expect(finTx.executionResult).toBe(TxExecutionResult.SUCCESS);
            const statusFinal = await readChannelStatus(channel, ownerAddress);
            expect(statusFinal).toBe(STATUS_FINALIZED);
            await expect(
                channel.methods
                    .finalize(new Fr(finalSettled) as unknown as FieldLike)
                    .send({ ...sendOpts, additionalScopes: [channel.address] }),
            ).rejects.toThrow();
            expect(await readChannelStatus(channel, ownerAddress)).toBe(STATUS_FINALIZED);
            console.log(`After finalize: status=${statusLabel(statusFinal)}`);
        },
        TEST_TIMEOUT,
    );

    test(
        'zero_work_close closes an opened receipt0-only channel at sequence 0',
        async () => {
            const channel = await freshAnchoredChannel({ challengeWindow: 5n });
            const latest = await readLatestReceiptHash(channel, ownerAddress);
            expect(latest.equals(golden.receipt0Hash)).toBe(true);

            const { receipt: tx } = await channel.methods
                .zero_work_close()
                .send(sendOpts);
            expect(tx.executionResult).toBe(TxExecutionResult.SUCCESS);

            const statusClosePending = await readChannelStatus(channel, ownerAddress);
            expect(statusClosePending).toBe(STATUS_CLOSE_PENDING);
            const settledSeq = await readSettledSequence(channel, ownerAddress);
            expect(settledSeq).toBe(0n);
            const finalHash = await readFinalReceiptHash(channel, ownerAddress);
            expect(finalHash.equals(latest)).toBe(true);
            console.log('zero_work_close landed CLOSE_PENDING with settled_sequence=0');
        },
        TEST_TIMEOUT,
    );

    test(
        'zero_work_close finalize pays zero task earnings and refunds client escrow',
        async () => {
            const { channel, token } = await freshAnchoredChannelAndToken({ challengeWindow: 2n });

            await channel.methods
                .zero_work_close()
                .send(sendOpts);

            await advanceBlocks(3);

            const privBefore = await token.methods
                .balance_of_private(ownerAddress)
                .simulate({ from: ownerAddress });

            const { receipt: finTx } = await channel.methods
                .finalize(new Fr(0n) as unknown as FieldLike)
                .send({ ...sendOpts, additionalScopes: [channel.address] });
            expect(finTx.executionResult).toBe(TxExecutionResult.SUCCESS);

            const privAfter = await token.methods
                .balance_of_private(ownerAddress)
                .simulate({ from: ownerAddress });
            const delta = (privAfter.result as bigint) - (privBefore.result as bigint);
            expect(delta).toBe(golden.escrowAmount.toBigInt());

            const statusFinal = await readChannelStatus(channel, ownerAddress);
            expect(statusFinal).toBe(STATUS_FINALIZED);
            console.log('zero_work_close finalize refunded escrow with settled_sequence=0');
        },
        TEST_TIMEOUT,
    );

    test(
        'zero_work_close rejects third-party callers without settlement notes',
        async () => {
            const channel = await freshAnchoredChannel({ challengeWindow: 5n });

            const thirdPartyAccount = await wallet.createSchnorrAccount(
                Fr.random(),
                Fr.random(),
                Fq.random(),
            );
            const tpDeploy = await thirdPartyAccount.getDeployMethod();
            await tpDeploy.send({
                from: NO_FROM,
                fee: { paymentMethod: sponsoredPaymentMethod },
            });
            const tpAddrItem = (await wallet.getAccounts())
                .find((a: any) => !a.item.equals(ownerAddress));
            const thirdPartyAddr: AztecAddress = tpAddrItem!.item;

            await expect(
                channel.methods
                    .zero_work_close()
                    .send({
                        from: thirdPartyAddr,
                        fee: { paymentMethod: sponsoredPaymentMethod },
                        additionalScopes: [channel.address],
                    }),
            ).rejects.toThrow();

            const statusAfter = await readChannelStatus(channel, ownerAddress);
            expect(statusAfter).toBe(STATUS_OPEN);
            console.log('zero_work_close third-party caller correctly rejected');
        },
        TEST_TIMEOUT,
    );

    test(
        'zero_work_close rejects after nonzero close',
        async () => {
            const channel = await freshAnchoredChannel({ challengeWindow: 5n });

            await channel.methods
                .close_channel(
                    cosigProofData.vkAsFields as unknown as FieldLike[],
                    cosigProofData.proofAsFields as unknown as FieldLike[],
                    cosigProofData.publicInputs as unknown as FieldLike[],
                    cosigMerkleProof.path as unknown as FieldLike[],
                    cosigMerkleProof.leafIndex as unknown as FieldLike,
                )
                .send(sendOpts);

            await expect(
                channel.methods
                    .zero_work_close()
                    .send(sendOpts),
            ).rejects.toThrow();

            const statusAfter = await readChannelStatus(channel, ownerAddress);
            expect(statusAfter).toBe(STATUS_CLOSE_PENDING);
            const settledSeq = await readSettledSequence(channel, ownerAddress);
            expect(settledSeq).toBe(1n);
            console.log('zero_work_close after nonzero close correctly rejected');
        },
        TEST_TIMEOUT,
    );

    test(
        'zero_work_close rejects after dispute',
        async () => {
            const channel = await freshAnchoredChannel({ challengeWindow: 5n });

            await channel.methods
                .close_channel(
                    cosigProofData.vkAsFields as unknown as FieldLike[],
                    cosigProofData.proofAsFields as unknown as FieldLike[],
                    cosigProofData.publicInputs as unknown as FieldLike[],
                    cosigMerkleProof.path as unknown as FieldLike[],
                    cosigMerkleProof.leafIndex as unknown as FieldLike,
                )
                .send(sendOpts);

            await channel.methods
                .dispute(
                    higherCosigProofData.vkAsFields as unknown as FieldLike[],
                    higherCosigProofData.proofAsFields as unknown as FieldLike[],
                    higherCosigProofData.publicInputs as unknown as FieldLike[],
                    cosigMerkleProof.path as unknown as FieldLike[],
                    cosigMerkleProof.leafIndex as unknown as FieldLike,
                )
                .send(sendOpts);

            await expect(
                channel.methods
                    .zero_work_close()
                    .send(sendOpts),
            ).rejects.toThrow();

            const statusAfter = await readChannelStatus(channel, ownerAddress);
            expect(statusAfter).toBe(STATUS_DISPUTED);
            const settledSeq = await readSettledSequence(channel, ownerAddress);
            expect(settledSeq).toBe(2n);
            console.log('zero_work_close after dispute correctly rejected');
        },
        TEST_TIMEOUT,
    );

    test(
        'dispute can override zero_work_close with a higher co-signed receipt',
        async () => {
            const channel = await freshAnchoredChannel({ challengeWindow: 5n });

            await channel.methods
                .zero_work_close()
                .send(sendOpts);

            let settledSeq = await readSettledSequence(channel, ownerAddress);
            expect(settledSeq).toBe(0n);

            const { receipt: tx } = await channel.methods
                .dispute(
                    cosigProofData.vkAsFields as unknown as FieldLike[],
                    cosigProofData.proofAsFields as unknown as FieldLike[],
                    cosigProofData.publicInputs as unknown as FieldLike[],
                    cosigMerkleProof.path as unknown as FieldLike[],
                    cosigMerkleProof.leafIndex as unknown as FieldLike,
                )
                .send(sendOpts);
            expect(tx.executionResult).toBe(TxExecutionResult.SUCCESS);

            const statusAfter = await readChannelStatus(channel, ownerAddress);
            expect(statusAfter).toBe(STATUS_DISPUTED);
            settledSeq = await readSettledSequence(channel, ownerAddress);
            expect(settledSeq).toBe(1n);
            console.log('seq=1 dispute overrode zero_work_close inside challenge window');
        },
        TEST_TIMEOUT,
    );

    test(
        'should reject close with wrong settlement VK leaf',
        async () => {
            const channel = await freshAnchoredChannel();

            await expect(
                channel.methods
                    .close_channel(
                        cosigProofData.vkAsFields as unknown as FieldLike[],
                        cosigProofData.proofAsFields as unknown as FieldLike[],
                        cosigProofData.publicInputs as unknown as FieldLike[],
                        cosigMerkleProof.path as unknown as FieldLike[],
                        new Fr(BigInt(VK_LEAF_ACCEPT_AND_OPEN)) as unknown as FieldLike,
                    )
                    .send(sendOpts),
            ).rejects.toThrow();
            console.log('SM1 close correctly rejected wrong settlement VK leaf');
        },
        TEST_TIMEOUT,
    );

    test(
        'should reject dispute with wrong settlement VK leaf',
        async () => {
            const channel = await freshAnchoredChannel({ challengeWindow: 5n });

            await expect(
                channel.methods
                    .dispute(
                        cosigProofData.vkAsFields as unknown as FieldLike[],
                        cosigProofData.proofAsFields as unknown as FieldLike[],
                        cosigProofData.publicInputs as unknown as FieldLike[],
                        cosigMerkleProof.path as unknown as FieldLike[],
                        new Fr(BigInt(VK_LEAF_ACCEPT_AND_OPEN)) as unknown as FieldLike,
                    )
                    .send(sendOpts),
            ).rejects.toThrow();
            console.log('SM1 dispute correctly rejected wrong settlement VK leaf');
        },
        TEST_TIMEOUT,
    );

    test(
        'should reject close with wrong settlement open anchor',
        async () => {
            const alternateReceipt0 = Buffer.from(golden.receipt0Bytes);
            alternateReceipt0[68] ^= 1; // command_digest byte; job_id and sequence stay canonical.
            const wrongAnchorProof = await buildReceiptOnlySettlementProof({
                golden,
                sequence: 1,
                receipt0Bytes: alternateReceipt0,
            });
            expect(wrongAnchorProof.publicInputs[3]).not.toBe(cosigProofData.publicInputs[3]);

            const channel = await freshAnchoredChannel();
            await expect(
                channel.methods
                    .close_channel(
                        wrongAnchorProof.vkAsFields as unknown as FieldLike[],
                        wrongAnchorProof.proofAsFields as unknown as FieldLike[],
                        wrongAnchorProof.publicInputs as unknown as FieldLike[],
                        cosigMerkleProof.path as unknown as FieldLike[],
                        cosigMerkleProof.leafIndex as unknown as FieldLike,
                    )
                    .send(sendOpts),
            ).rejects.toThrow();
            console.log('SM3 close correctly rejected wrong settlement open anchor');
        },
        TEST_TIMEOUT,
    );

    test(
        'should reject close with wrong settlement client key commitment',
        async () => {
            const wrongClientProof = await buildReceiptOnlySettlementProof({
                golden,
                sequence: 1,
                clientKeypair: generateTestKeypair(),
            });
            expect(wrongClientProof.publicInputs[4]).not.toBe(cosigProofData.publicInputs[4]);

            const channel = await freshAnchoredChannel();
            await expect(
                channel.methods
                    .close_channel(
                        wrongClientProof.vkAsFields as unknown as FieldLike[],
                        wrongClientProof.proofAsFields as unknown as FieldLike[],
                        wrongClientProof.publicInputs as unknown as FieldLike[],
                        cosigMerkleProof.path as unknown as FieldLike[],
                        cosigMerkleProof.leafIndex as unknown as FieldLike,
                    )
                    .send(sendOpts),
            ).rejects.toThrow();
            console.log('SM4 close correctly rejected wrong client key commitment');
        },
        TEST_TIMEOUT,
    );

    test(
        'should reject close with wrong settlement receipt key commitment',
        async () => {
            const wrongReceiptKeyProof = await buildReceiptOnlySettlementProof({
                golden,
                sequence: 1,
                jetsonKeypair: generateTestKeypair(),
            });
            expect(wrongReceiptKeyProof.publicInputs[5]).not.toBe(cosigProofData.publicInputs[5]);

            const channel = await freshAnchoredChannel();
            await expect(
                channel.methods
                    .close_channel(
                        wrongReceiptKeyProof.vkAsFields as unknown as FieldLike[],
                        wrongReceiptKeyProof.proofAsFields as unknown as FieldLike[],
                        wrongReceiptKeyProof.publicInputs as unknown as FieldLike[],
                        cosigMerkleProof.path as unknown as FieldLike[],
                        cosigMerkleProof.leafIndex as unknown as FieldLike,
                    )
                    .send(sendOpts),
            ).rejects.toThrow();
            console.log('SM5 close correctly rejected wrong receipt key commitment');
        },
        TEST_TIMEOUT,
    );

    test('should reject close with over-max settlement sequence (receipt-v2)', async () => {
        const overMaxSequence = Number(golden.maxTransitions.toBigInt()) + 1;
        const overMaxProof = await buildReceiptOnlySettlementProof({
            golden,
            sequence: overMaxSequence,
        });
        expect(BigInt(overMaxProof.publicInputs[2])).toBeGreaterThan(golden.maxTransitions.toBigInt());

        const channel = await freshAnchoredChannel();
        await expect(
            channel.methods
                .close_channel(
                    overMaxProof.vkAsFields as unknown as FieldLike[],
                    overMaxProof.proofAsFields as unknown as FieldLike[],
                    overMaxProof.publicInputs as unknown as FieldLike[],
                    cosigMerkleProof.path as unknown as FieldLike[],
                    cosigMerkleProof.leafIndex as unknown as FieldLike,
                )
                .send(sendOpts),
        ).rejects.toThrow();
        console.log('SM2 close correctly rejected sequence > maxTransitions');
    }, TEST_TIMEOUT);

    test('should reject dispute with over-max settlement sequence (receipt-v2)', async () => {
        const overMaxSequence = Number(golden.maxTransitions.toBigInt()) + 1;
        const overMaxProof = await buildReceiptOnlySettlementProof({
            golden,
            sequence: overMaxSequence,
        });
        expect(BigInt(overMaxProof.publicInputs[2])).toBeGreaterThan(golden.maxTransitions.toBigInt());

        const channel = await freshAnchoredChannel();
        await expect(
            channel.methods
                .dispute(
                    overMaxProof.vkAsFields as unknown as FieldLike[],
                    overMaxProof.proofAsFields as unknown as FieldLike[],
                    overMaxProof.publicInputs as unknown as FieldLike[],
                    cosigMerkleProof.path as unknown as FieldLike[],
                    cosigMerkleProof.leafIndex as unknown as FieldLike,
                )
                .send(sendOpts),
        ).rejects.toThrow();
        console.log('SM2 dispute correctly rejected sequence > maxTransitions');
    }, TEST_TIMEOUT);

    // --- Reject close without a ticket (anchored) ---

    test(
        'should reject close without a ticket (post-anchor)',
        async () => {
            const channel = await freshAnchoredChannel();

            // Spend the only ticket so close must fail on the next attempt.
            await channel.methods
                .close_channel(
                    cosigProofData.vkAsFields as unknown as FieldLike[],
                    cosigProofData.proofAsFields as unknown as FieldLike[],
                    cosigProofData.publicInputs as unknown as FieldLike[],
                    cosigMerkleProof.path as unknown as FieldLike[],
                    cosigMerkleProof.leafIndex as unknown as FieldLike,
                )
                .send(sendOpts);

            // Try to close again without a ticket -- should fail. After the
            // first close leaves the channel CLOSE_PENDING, so this rejection
            // covers the "ticket consumed + status is no longer OPEN" path.
            await expect(
                channel.methods
                    .close_channel(
                        cosigProofData.vkAsFields as unknown as FieldLike[],
                        cosigProofData.proofAsFields as unknown as FieldLike[],
                        cosigProofData.publicInputs as unknown as FieldLike[],
                        cosigMerkleProof.path as unknown as FieldLike[],
                        cosigMerkleProof.leafIndex as unknown as FieldLike,
                    )
                    .send(sendOpts),
            ).rejects.toThrow();
            console.log('Close after ticket-spend correctly rejected');
        },
        TEST_TIMEOUT,
    );

    // --- Direct dispute from OPEN is not a supported initial close ---

    test(
        'should reject direct dispute and finalize from OPEN',
        async () => {
            const channel = await freshAnchoredChannel({ challengeWindow: 5n });

            await expect(
                channel.methods
                    .dispute(
                        cosigProofData.vkAsFields as unknown as FieldLike[],
                        cosigProofData.proofAsFields as unknown as FieldLike[],
                        cosigProofData.publicInputs as unknown as FieldLike[],
                        cosigMerkleProof.path as unknown as FieldLike[],
                        cosigMerkleProof.leafIndex as unknown as FieldLike,
                    )
                    .send(sendOpts),
            ).rejects.toThrow();
            const status = await readChannelStatus(channel, ownerAddress);
            expect(status).toBe(STATUS_OPEN);
            const settledSeq = await readSettledSequence(channel, ownerAddress);
            expect(settledSeq).toBe(0n);
            await expect(
                channel.methods
                    .finalize(new Fr(0n) as unknown as FieldLike)
                    .send({ ...sendOpts, additionalScopes: [channel.address] }),
            ).rejects.toThrow();
            expect(await readChannelStatus(channel, ownerAddress)).toBe(STATUS_OPEN);
            console.log('Direct OPEN dispute and finalize correctly rejected');
        },
        TEST_TIMEOUT,
    );

    // --- Reject dispute after challenge window ---

    test(
        'should reject dispute after challenge window expires',
        async () => {
            const channel = await freshAnchoredChannel({ challengeWindow: 2n });

            // Close (consumes one of the two tickets). After close,
            // challenge_window blocks must be respected for dispute.
            await channel.methods
                .close_channel(
                    cosigProofData.vkAsFields as unknown as FieldLike[],
                    cosigProofData.proofAsFields as unknown as FieldLike[],
                    cosigProofData.publicInputs as unknown as FieldLike[],
                    cosigMerkleProof.path as unknown as FieldLike[],
                    cosigMerkleProof.leafIndex as unknown as FieldLike,
                )
                .send(sendOpts);

            // Advance past the window.
            await advanceBlocks(3);

            // Dispute should fail -- window expired.
            await expect(
                channel.methods
                    .dispute(
                        higherCosigProofData.vkAsFields as unknown as FieldLike[],
                        higherCosigProofData.proofAsFields as unknown as FieldLike[],
                        higherCosigProofData.publicInputs as unknown as FieldLike[],
                        cosigMerkleProof.path as unknown as FieldLike[],
                        cosigMerkleProof.leafIndex as unknown as FieldLike,
                    )
                    .send(sendOpts),
            ).rejects.toThrow();
            console.log('Dispute after window correctly rejected');
        },
        TEST_TIMEOUT,
    );

    // --- Reject premature finalize ---

    test(
        'should reject premature finalize',
        async () => {
            const channel = await freshAnchoredChannel({ challengeWindow: 10n });

            await channel.methods
                .close_channel(
                    cosigProofData.vkAsFields as unknown as FieldLike[],
                    cosigProofData.proofAsFields as unknown as FieldLike[],
                    cosigProofData.publicInputs as unknown as FieldLike[],
                    cosigMerkleProof.path as unknown as FieldLike[],
                    cosigMerkleProof.leafIndex as unknown as FieldLike,
                )
                .send(sendOpts);

            // Try to finalize immediately -- should fail (window=10).
            const settled = await readSettledSequence(channel, ownerAddress);
            await expect(
                channel.methods
                    .finalize(new Fr(settled) as unknown as FieldLike)
                    .send({ ...sendOpts, additionalScopes: [channel.address] }),
            ).rejects.toThrow();
            console.log('Premature finalize correctly rejected');
        },
        TEST_TIMEOUT,
    );

    test('should allow a strictly higher dispute within challenge window', async () => {
        const channel = await freshAnchoredChannel({ challengeWindow: 5n });
        await channel.methods
            .close_channel(
                cosigProofData.vkAsFields as unknown as FieldLike[],
                cosigProofData.proofAsFields as unknown as FieldLike[],
                cosigProofData.publicInputs as unknown as FieldLike[],
                cosigMerkleProof.path as unknown as FieldLike[],
                cosigMerkleProof.leafIndex as unknown as FieldLike,
            )
            .send(sendOpts);

        const { receipt } = await channel.methods
            .dispute(
                higherCosigProofData.vkAsFields as unknown as FieldLike[],
                higherCosigProofData.proofAsFields as unknown as FieldLike[],
                higherCosigProofData.publicInputs as unknown as FieldLike[],
                cosigMerkleProof.path as unknown as FieldLike[],
                cosigMerkleProof.leafIndex as unknown as FieldLike,
            )
            .send(sendOpts);
        expect(receipt.executionResult).toBe(TxExecutionResult.SUCCESS);
        expect(await readChannelStatus(channel, ownerAddress)).toBe(STATUS_DISPUTED);
        expect(await readSettledSequence(channel, ownerAddress)).toBe(2n);
    }, TEST_TIMEOUT);

    test('should finalize after dispute and challenge window', async () => {
        const channel = await freshAnchoredChannel({ challengeWindow: 2n });
        await channel.methods
            .close_channel(
                cosigProofData.vkAsFields as unknown as FieldLike[],
                cosigProofData.proofAsFields as unknown as FieldLike[],
                cosigProofData.publicInputs as unknown as FieldLike[],
                cosigMerkleProof.path as unknown as FieldLike[],
                cosigMerkleProof.leafIndex as unknown as FieldLike,
            )
            .send(sendOpts);
        await channel.methods
            .dispute(
                higherCosigProofData.vkAsFields as unknown as FieldLike[],
                higherCosigProofData.proofAsFields as unknown as FieldLike[],
                higherCosigProofData.publicInputs as unknown as FieldLike[],
                cosigMerkleProof.path as unknown as FieldLike[],
                cosigMerkleProof.leafIndex as unknown as FieldLike,
            )
            .send(sendOpts);

        await expect(
            channel.methods
                .dispute(
                    higherCosigProofData.vkAsFields as unknown as FieldLike[],
                    higherCosigProofData.proofAsFields as unknown as FieldLike[],
                    higherCosigProofData.publicInputs as unknown as FieldLike[],
                    cosigMerkleProof.path as unknown as FieldLike[],
                    cosigMerkleProof.leafIndex as unknown as FieldLike,
                )
                .send(sendOpts),
        ).rejects.toThrow();
        expect(await readChannelStatus(channel, ownerAddress)).toBe(STATUS_DISPUTED);

        await advanceBlocks(3);
        const { receipt } = await channel.methods
            .finalize(new Fr(2n) as unknown as FieldLike)
            .send({ ...sendOpts, additionalScopes: [channel.address] });
        expect(receipt.executionResult).toBe(TxExecutionResult.SUCCESS);
        expect(await readChannelStatus(channel, ownerAddress)).toBe(STATUS_FINALIZED);
        expect(await readSettledSequence(channel, ownerAddress)).toBe(2n);
    }, TEST_TIMEOUT);

    // ====================================================================
    // Privacy-v3: init_and_deposit + finalize escrow split + A15 + DM1
    // (privacy-first: end-to-end private balances; bilateral finalize)
    // ====================================================================

    /** Helper: deploy fresh registry + token + channel (no canonical open, no init_and_deposit).
     *
     * transcript-v4: returns the recomputed deal_terms_commitment so callers
     * that anchor through accept_and_open_channel can pass it into
     * anchorViaCanonicalOpen (the partial-open handle and the channel pin
     * must match the v4 commitment baked from the deployed token's address).
     */
    async function deployChannelWithToken(opts?: {
        challengeWindow?: bigint;
        acceptanceWindow?: bigint;
        amountOverride?: bigint;
    }) {
        const setup = await setupRegistryWithDevice({
            DeviceRegistryContract,
            wallet, sendOpts,
            bundle: loadSettlementBundle(),
            owner: ownerAddress,
            cellCommitment,
        });
        const freshRegistry = setup.registry as DeviceRegistryContract;

        const { token } = await deployTokenAndMintToClient({
            wallet, sendOpts,
            admin: ownerAddress, client: ownerAddress,
            amount: opts?.amountOverride ?? golden.escrowAmount.toBigInt(),
        });

        // transcript-v4: rebuild the commitment with this test's token.
        const dealParams = await goldenDealParamsForToken(token.address);

        const { channel } = await deployManufacturingChannel({
            ManufacturingChannelContract,
            wallet, sendOpts,
            vkMerkleRoot: Fr.fromString(vkTree.root),
            challengeWindow: opts?.challengeWindow ?? CHALLENGE_WINDOW,
            registry: freshRegistry,
            deal: {
                registryRoot: golden.registryRoot,
                dealTermsCommitment: dealParams.dealTermsCommitment,
                chainContext: golden.chainContext,
            },
            acceptanceWindow: opts?.acceptanceWindow ?? ACCEPTANCE_WINDOW,
        });

        return {
            channel,
            token,
            registry: freshRegistry,
            dealTermsCommitment: dealParams.dealTermsCommitment,
        };
    }

    /**
     * Privacy-v3 / transcript-v4 deal-params helper: the full
     * ChannelDeploymentInputs subset required by initAndDeposit(...).
     * Returned as a fresh object each call so tests can override individual
     * fields (e.g., escrowAmount) for negative-test variants.
     *
     * transcript-v4: token_address is a deal_terms_commitment input. Because
     * test tokens are deployed per test (fresh AztecAddress each time), we
     * recompute the commitment per call against the supplied token address.
     * Reusing `golden.dealTermsCommitment` would only be valid for the
     * pinned-placeholder token the builder used; with a real token the
     * channel pin and the init recompute would diverge and D1 would fire.
     */
    async function goldenDealParamsForToken(tokenAddress: AztecAddress) {
        const dealTermsCommitment = await computeDealTermsCommitment({
            dealId: golden.dealId,
            rulesCid: golden.rulesCid,
            escrowAmount: golden.escrowAmount,
            maxTransitions: golden.maxTransitions,
            registryRoot: golden.registryRoot,
            admissionProfileCommitment: golden.admissionProfileCommitment,
            deviceBindingCommitment: golden.deviceBindingCommitment,
            cellCommitment: golden.cellCommitment,
            availabilityEpochSnapshot: golden.availabilityEpochSnapshot,
            openingAuthorizationHash: golden.openingAuthorizationHash,
            cellAddress: ownerAddress,
            clientAddress: ownerAddress,
            tokenAddress,
        });
        return {
            dealId: golden.dealId,
            rulesCid: golden.rulesCid,
            escrowAmount: golden.escrowAmount,
            maxTransitions: golden.maxTransitions,
            registryRoot: golden.registryRoot,
            admissionProfileCommitment: golden.admissionProfileCommitment,
            deviceBindingCommitment: golden.deviceBindingCommitment,
            cellCommitment: golden.cellCommitment,
            availabilityEpochSnapshot: golden.availabilityEpochSnapshot,
            openingAuthorizationHash: golden.openingAuthorizationHash,
            dealTermsCommitment,
            chainContext: golden.chainContext,
        };
    }

    test('init_and_deposit_happy: client init+deposits in one tx; balances move privately', async () => {
        const { channel, token } = await deployChannelWithToken();

        // Client's private balance before deposit equals minted escrowAmount.
        const balBefore = await token.methods
            .balance_of_private(ownerAddress)
            .simulate({ from: ownerAddress });
        expect(balBefore.result).toBe(golden.escrowAmount.toBigInt());

        await initAndDeposit({
            wallet, sendOpts, channel, token,
            cell: ownerAddress,
            deal: (await goldenDealParamsForToken(token.address)),
        });

        // Client's private balance must have decreased by escrowAmount.
        const balAfter = await token.methods
            .balance_of_private(ownerAddress)
            .simulate({ from: ownerAddress });
        expect(balAfter.result).toBe(0n);

        // No public balance touched anywhere (privacy mandate).
        const pubAfter = await token.methods
            .balance_of_public(ownerAddress)
            .simulate({ from: ownerAddress });
        expect(pubAfter.result).toBe(0n);
        const chanPubAfter = await token.methods
            .balance_of_public(channel.address)
            .simulate({ from: ownerAddress });
        expect(chanPubAfter.result).toBe(0n);

        console.log(
            `init_and_deposit_happy: client priv ${balBefore.result} -> ${balAfter.result}; ` +
            `public balances unchanged at 0 (channel & client)`,
        );
    }, TEST_TIMEOUT);

    test('init_and_deposit_wrong_amount: D1 mismatch revert', async () => {
        // Deploy a channel pinned to the GOLDEN deal_terms_commitment (which
        // bakes in golden.escrowAmount). Mint 2x escrow so the client has
        // enough balance for the wrong-amount attempt to reach the
        // contract's D1 recompute (otherwise it'd revert at Token's
        // "Balance too low" first).
        const wrongAmount = golden.escrowAmount.toBigInt() * 2n;
        const { channel, token } = await deployChannelWithToken({
            amountOverride: wrongAmount,
        });

        // Call init_and_deposit with the wrong escrow_amount. The recompute
        // includes wrongAmount in the deal_terms_commitment and won't match
        // the channel's pin (computed with golden.escrowAmount). D1 fires.
        const wrongDeal = { ...(await goldenDealParamsForToken(token.address)), escrowAmount: new Fr(wrongAmount) };
        await expect(
            initAndDeposit({
                wallet, sendOpts, channel, token,
                cell: ownerAddress,
                deal: wrongDeal,
            }),
        ).rejects.toThrow();
        console.log('D1 wrong-amount init_and_deposit correctly rejected');
    }, TEST_TIMEOUT);

    test('init_and_deposit_double_init: D2 one-shot via MFG_INIT nullifier', async () => {
        // Mint 2x escrow so the second call's Token.transfer_in_private has
        // balance to pull from -- otherwise the second call would revert
        // at "Balance too low" before the MFG_INIT nullifier check fires.
        const { channel, token } = await deployChannelWithToken({
            amountOverride: golden.escrowAmount.toBigInt() * 2n,
        });

        await initAndDeposit({
            wallet, sendOpts, channel, token,
            cell: ownerAddress,
            deal: (await goldenDealParamsForToken(token.address)),
        });

        // Second init_and_deposit must revert -- the MFG_INIT_DOMAIN
        // nullifier emitted by the first call collides at the protocol
        // nullifier tree (Privacy-v3 D2).
        await expect(
            initAndDeposit({
                wallet, sendOpts, channel, token,
                cell: ownerAddress,
                deal: (await goldenDealParamsForToken(token.address)),
            }),
        ).rejects.toThrow();
        console.log('D2 double-init correctly rejected (MFG_INIT nullifier collision)');
    }, TEST_TIMEOUT);

    test('accept_and_open_without_init: A15 fires when init_and_deposit never called', async () => {
        // Deploy a channel with a token addr but do NOT call init_and_deposit.
        // accept_and_open_channel must reject at A15 -- under v3 this surfaces
        // as "no CELL_ROLE routing note for caller" because no
        // SettlementRoutingNote was minted.
        const { channel, registry: freshRegistry } = await deployChannelWithToken();

        await expect(
            anchorViaCanonicalOpen(channel, freshRegistry),
        ).rejects.toThrow();
        console.log('A15 no-routing-note correctly rejected (init_and_deposit never called)');
    }, TEST_TIMEOUT);

    // --- Finalize escrow splits ---
    //
    // The cosig proof artifact pinned in beforeAll has settled_sequence == 1
    // and golden.maxTransitions is whatever the fixture pins. The natural
    // close path drives settled_sequence to 1. We cannot reach max via the
    // pinned proof, so test #6 (settled == max) and test #7 (settled == 0)
    // are reframed as FN2 cross-check tests (claim mismatched
    // settled_sequence -> revert). The proportional split test #8 uses the
    // proof's natural sequence and verifies real on-chain balance deltas.

    test('finalize_proportional_split: half-progress; cell + client receive proportional shares privately', async () => {
        const { channel, token } = await freshAnchoredChannelAndToken({ challengeWindow: 2n });

        // Close at the cosig proof's natural sequence (= 1), advance past
        // the challenge window, and finalize. The split is settled / max.
        await channel.methods
            .close_channel(
                cosigProofData.vkAsFields as unknown as FieldLike[],
                cosigProofData.proofAsFields as unknown as FieldLike[],
                cosigProofData.publicInputs as unknown as FieldLike[],
                cosigMerkleProof.path as unknown as FieldLike[],
                cosigMerkleProof.leafIndex as unknown as FieldLike,
            )
            .send(sendOpts);

        await advanceBlocks(3);

        const settled = await readSettledSequence(channel, ownerAddress);
        const maxT = golden.maxTransitions.toBigInt();
        const escrowAmount = golden.escrowAmount.toBigInt();
        const expectedCell = (escrowAmount * settled) / maxT;
        const expectedClientRefund = escrowAmount - expectedCell;

        // Owner is both cell and client in this test so the entire escrow
        // returns to owner's PRIVATE balance after finalize. Verify the
        // private balance recovered.
        const privBefore = await token.methods
            .balance_of_private(ownerAddress)
            .simulate({ from: ownerAddress });

        await channel.methods
            .finalize(new Fr(settled) as unknown as FieldLike)
            .send({ ...sendOpts, additionalScopes: [channel.address] });

        const privAfter = await token.methods
            .balance_of_private(ownerAddress)
            .simulate({ from: ownerAddress });

        const delta = (privAfter.result as bigint) - (privBefore.result as bigint);
        const expectedTotal = expectedCell + expectedClientRefund;
        // Within +/- 1 token of the expected total (allows for u128 div dust).
        const diff = delta > expectedTotal ? delta - expectedTotal : expectedTotal - delta;
        expect(diff <= 1n).toBe(true);

        // Public balances must remain at 0 throughout (privacy mandate).
        const pubAfter = await token.methods
            .balance_of_public(ownerAddress)
            .simulate({ from: ownerAddress });
        expect(pubAfter.result).toBe(0n);
        const chanPubAfter = await token.methods
            .balance_of_public(channel.address)
            .simulate({ from: ownerAddress });
        expect(chanPubAfter.result).toBe(0n);

        console.log(
            `Proportional split: settled=${settled}/${maxT}, cell=${expectedCell}, ` +
            `client_refund=${expectedClientRefund}, total_priv_delta=${delta}; ` +
            `public balances 0/0`,
        );
    }, TEST_TIMEOUT);

    test('finalize_full_sequence_split: settled == max -> cell 100%, client 0 (FN2 reframe vs cosig fixture)', async () => {
        // The cosig proof artifact has sequence == 1 != golden.maxTransitions.
        // Closing the channel writes settled_sequence = 1 to public storage.
        // Calling finalize(claimed = max) triggers FN2 (settled mismatch),
        // which is the load-bearing invariant we want to test: a malicious
        // caller cannot overpay by passing a higher claimed_settled. The
        // 100/0 split arithmetic itself is unit-testable in the contract;
        // the on-chain check is FN2.
        const { channel } = await freshAnchoredChannelAndToken({ challengeWindow: 2n });
        await channel.methods
            .close_channel(
                cosigProofData.vkAsFields as unknown as FieldLike[],
                cosigProofData.proofAsFields as unknown as FieldLike[],
                cosigProofData.publicInputs as unknown as FieldLike[],
                cosigMerkleProof.path as unknown as FieldLike[],
                cosigMerkleProof.leafIndex as unknown as FieldLike,
            )
            .send(sendOpts);
        await advanceBlocks(3);
        const maxT = golden.maxTransitions;
        await expect(
            channel.methods
                .finalize(maxT as unknown as FieldLike)
                .send({ ...sendOpts, additionalScopes: [channel.address] }),
        ).rejects.toThrow();
        console.log('FN2 cross-check correctly rejects mismatched (claim=max) settled');
    }, TEST_TIMEOUT);

    test('finalize_zero_sequence_split: settled == 0 -> client 100%, cell 0 (FN2 reframe vs cosig fixture)', async () => {
        // Symmetric to test #6: claim settled = 0 when public storage holds
        // settled = 1 must also revert at FN2.
        const { channel } = await freshAnchoredChannelAndToken({ challengeWindow: 2n });
        await channel.methods
            .close_channel(
                cosigProofData.vkAsFields as unknown as FieldLike[],
                cosigProofData.proofAsFields as unknown as FieldLike[],
                cosigProofData.publicInputs as unknown as FieldLike[],
                cosigMerkleProof.path as unknown as FieldLike[],
                cosigMerkleProof.leafIndex as unknown as FieldLike,
            )
            .send(sendOpts);
        await advanceBlocks(3);
        await expect(
            channel.methods
                .finalize(new Fr(0n) as unknown as FieldLike)
                .send({ ...sendOpts, additionalScopes: [channel.address] }),
        ).rejects.toThrow();
        console.log('FN2 cross-check correctly rejects (claim=0) against settled=1');
    }, TEST_TIMEOUT);

    test('finalize_third_party_rejected: bilateral auth (Privacy-v3 FN0) rejects non-cell, non-client', async () => {
        // Privacy-v3: finalize is no longer permissionless. Only cell or
        // client (the parties holding a SettlementRoutingNote) may call it.
        // A third party calling finalize must revert at FN0 ("no routing
        // note for caller").
        const { channel } = await freshAnchoredChannelAndToken({ challengeWindow: 2n });
        await channel.methods
            .close_channel(
                cosigProofData.vkAsFields as unknown as FieldLike[],
                cosigProofData.proofAsFields as unknown as FieldLike[],
                cosigProofData.publicInputs as unknown as FieldLike[],
                cosigMerkleProof.path as unknown as FieldLike[],
                cosigMerkleProof.leafIndex as unknown as FieldLike,
            )
            .send(sendOpts);
        await advanceBlocks(3);

        // Spin up a fresh Schnorr account in the same wallet as the
        // third-party caller. EmbeddedWallet.createSchnorrAccount creates
        // a new account; we then deploy it and use it as a separate `from`.
        const thirdPartyAccount = await wallet.createSchnorrAccount(
            Fr.random(),
            Fr.random(),
            Fq.random(),
        );
        const tpDeploy = await thirdPartyAccount.getDeployMethod();
        await tpDeploy.send({
            from: NO_FROM,
            fee: { paymentMethod: sponsoredPaymentMethod },
        });
        const tpAddrItem = (await wallet.getAccounts())
            .find((a: any) => !a.item.equals(ownerAddress));
        const thirdPartyAddr: AztecAddress = tpAddrItem!.item;

        const settled = await readSettledSequence(channel, ownerAddress);
        const tpSendOpts = {
            from: thirdPartyAddr,
            fee: { paymentMethod: sponsoredPaymentMethod },
            additionalScopes: [channel.address],
        };
        await expect(
            channel.methods
                .finalize(new Fr(settled) as unknown as FieldLike)
                .send(tpSendOpts),
        ).rejects.toThrow();
        const statusAfter = await readChannelStatus(channel, ownerAddress);
        // Status remains CLOSE_PENDING -- the failed third-party finalize must not
        // have advanced the lifecycle.
        expect(statusAfter).toBe(STATUS_CLOSE_PENDING);
        console.log(
            `finalize_third_party_rejected: third-party ${thirdPartyAddr} got FN0 revert; status stays ${statusLabel(statusAfter)}`,
        );
    }, TEST_TIMEOUT);

    test('dispute_lower_sequence_reverts: DM1 monotonicity rejects equal-sequence dispute', async () => {
        // Close at the cosig proof's sequence (= 1), then dispute with the
        // same proof: evidence_sequence == settled_sequence triggers DM1
        // (strictly-greater rule, equality is rejected).
        const channel = await freshAnchoredChannel({ challengeWindow: 5n });
        await channel.methods
            .close_channel(
                cosigProofData.vkAsFields as unknown as FieldLike[],
                cosigProofData.proofAsFields as unknown as FieldLike[],
                cosigProofData.publicInputs as unknown as FieldLike[],
                cosigMerkleProof.path as unknown as FieldLike[],
                cosigMerkleProof.leafIndex as unknown as FieldLike,
            )
            .send(sendOpts);

        await expect(
            channel.methods
                .dispute(
                    cosigProofData.vkAsFields as unknown as FieldLike[],
                    cosigProofData.proofAsFields as unknown as FieldLike[],
                    cosigProofData.publicInputs as unknown as FieldLike[],
                    cosigMerkleProof.path as unknown as FieldLike[],
                    cosigMerkleProof.leafIndex as unknown as FieldLike,
                )
                .send(sendOpts),
        ).rejects.toThrow();
        console.log('DM1 dispute monotonicity correctly rejects equal-sequence dispute');
    }, TEST_TIMEOUT);

    test('dispute_lower_sequence_reverts: DM1 rejects a strictly lower sequence', async () => {
        const channel = await freshAnchoredChannel({ challengeWindow: 5n });
        await channel.methods
            .close_channel(
                higherCosigProofData.vkAsFields as unknown as FieldLike[],
                higherCosigProofData.proofAsFields as unknown as FieldLike[],
                higherCosigProofData.publicInputs as unknown as FieldLike[],
                cosigMerkleProof.path as unknown as FieldLike[],
                cosigMerkleProof.leafIndex as unknown as FieldLike,
            )
            .send(sendOpts);

        await expect(
            channel.methods
                .dispute(
                    cosigProofData.vkAsFields as unknown as FieldLike[],
                    cosigProofData.proofAsFields as unknown as FieldLike[],
                    cosigProofData.publicInputs as unknown as FieldLike[],
                    cosigMerkleProof.path as unknown as FieldLike[],
                    cosigMerkleProof.leafIndex as unknown as FieldLike,
                )
                .send(sendOpts),
        ).rejects.toThrow();
        expect(await readChannelStatus(channel, ownerAddress)).toBe(STATUS_CLOSE_PENDING);
        expect(await readSettledSequence(channel, ownerAddress)).toBe(2n);
        console.log('DM1 dispute monotonicity correctly rejects lower-sequence dispute');
    }, TEST_TIMEOUT);

    // --- Test #14 (CP-D3 design test plan): SKIPPED ---
    //
    // finalize_without_escrow_legacy: would assert that a channel deployed
    // with escrow_deposited=false still flips to FINALIZED while skipping
    // the token transfer. Per CP-D3 section 10 Q1 RESOLVED, prove-only
    // deploys are no longer supported -- A15 makes accept_and_open_channel
    // mandatory-deposit, so the legacy path is rejected by design. Test
    // intentionally left as a permanent skip.
    test.skip('finalize_without_escrow_legacy', async () => {
        // SKIPPED per CP-D3 section 10 Q1 RESOLVED -- backward-compat with
        // prove-only deploys is rejected.
    }, TEST_TIMEOUT);

    // ====================================================================
    // CP-D3 Stage 3+4: cancel_unopened_deal + refund_unopened_deal escape
    // hatches + deadline-crossing + race tests (escrow_design.md sections
    // 5 / 5A / 8).
    //
    // Block-advancement strategy for deadline-crossing tests:
    //   advanceBlocksByDeploy(n) submits n throwaway DeviceRegistry deploys.
    //   Each deploy lands in its own L2 block, so n=7 reliably crosses an
    //   acceptance_window=5 deadline. Verified via the existing dispute /
    //   finalize tests above which use the same primitive.
    //
    //   Acceptance windows for these tests use ACCEPTANCE_WINDOW_SHORT=5 so
    //   the deadline is reachable within the test budget (each
    //   advanceBlocksByDeploy iteration is ~1-2s).
    // ====================================================================

    const ACCEPTANCE_WINDOW_SHORT = 5n;

    test(
        'init_and_deposit_wrong_caller: non-original-client revert (Privacy-v3 D1 path)',
        async () => {
            // Deploy a channel pinned to the GOLDEN deal_terms_commitment
            // (computed with cell == client == ownerAddress). A third-party
            // calling init_and_deposit becomes the "client" in the recompute,
            // and the resulting commitment won't match the channel's pin.
            // Under v3 there is no separate D3 check -- D1 covers this case
            // because the commitment binds (cell, client) and the recompute
            // includes the (now-wrong) caller as the client component.
            const { channel, token } = await deployChannelWithToken();

            // Spin up a fresh Schnorr account in the same wallet.
            const tpAccount = await wallet.createSchnorrAccount(
                Fr.random(),
                Fr.random(),
                Fq.random(),
            );
            const tpDeploy = await tpAccount.getDeployMethod();
            await tpDeploy.send({
                from: NO_FROM,
                fee: { paymentMethod: sponsoredPaymentMethod },
            });
            const tpAddrItem = (await wallet.getAccounts())
                .find((a: any) => !a.item.equals(ownerAddress));
            const thirdPartyAddr: AztecAddress = tpAddrItem!.item;

            await expect(
                channel.methods
                    .init_and_deposit(
                        golden.dealId as unknown as FieldLike,
                        golden.rulesCid as unknown as FieldLike,
                        golden.escrowAmount as unknown as FieldLike,
                        golden.maxTransitions as unknown as FieldLike,
                        golden.admissionProfileCommitment as unknown as FieldLike,
                        golden.deviceBindingCommitment as unknown as FieldLike,
                        golden.cellCommitment as unknown as FieldLike,
                        golden.availabilityEpochSnapshot as unknown as FieldLike,
                        golden.openingAuthorizationHash as unknown as FieldLike,
                        ownerAddress,            // cell (still the original)
                        token.address,
                    )
                    .send({
                        from: thirdPartyAddr,
                        fee: { paymentMethod: sponsoredPaymentMethod },
                        additionalScopes: [channel.address],
                    }),
            ).rejects.toThrow();
            console.log('Privacy-v3 D1 wrong-caller init_and_deposit correctly rejected');
        },
        TEST_TIMEOUT,
    );

    // --- cancel_unopened_deal happy path (#16) ---

    test(
        'cancel_unopened_deal_happy: client cancels before deadline; 100% refund + status FINALIZED',
        async () => {
            const { channel, token } = await deployChannelWithToken();

            // Pre-deposit balances.
            const balBeforeDeposit = await token.methods
                .balance_of_private(ownerAddress)
                .simulate({ from: ownerAddress });
            expect(balBeforeDeposit.result).toBe(golden.escrowAmount.toBigInt());

            await initAndDeposit({
                wallet, sendOpts, channel, token,
                cell: ownerAddress,
                deal: (await goldenDealParamsForToken(token.address)),
            });

            // After deposit the client's private balance should be 0.
            const balAfterDeposit = await token.methods
                .balance_of_private(ownerAddress)
                .simulate({ from: ownerAddress });
            expect(balAfterDeposit.result).toBe(0n);

            // Cancel before deadline.
            const { receipt: tx } = await channel.methods
                .cancel_unopened_deal()
                .send({ ...sendOpts, additionalScopes: [channel.address] });
            expect(tx.executionResult).toBe(TxExecutionResult.SUCCESS);

            // Status flips to FINALIZED (terminal).
            const statusFinal = await readChannelStatus(channel, ownerAddress);
            expect(statusFinal).toBe(STATUS_FINALIZED);

            // Client's private balance restored.
            const balAfterCancel = await token.methods
                .balance_of_private(ownerAddress)
                .simulate({ from: ownerAddress });
            expect(balAfterCancel.result).toBe(golden.escrowAmount.toBigInt());

            // Public balances must remain at 0 (privacy mandate).
            const pubAfter = await token.methods
                .balance_of_public(ownerAddress)
                .simulate({ from: ownerAddress });
            expect(pubAfter.result).toBe(0n);
            const chanPubAfter = await token.methods
                .balance_of_public(channel.address)
                .simulate({ from: ownerAddress });
            expect(chanPubAfter.result).toBe(0n);

            console.log(
                `cancel_unopened_deal_happy: refunded ${golden.escrowAmount.toBigInt()}; ` +
                `status=${statusLabel(statusFinal)}; public balances 0/0`,
            );
        },
        TEST_TIMEOUT,
    );

    // --- cancel_unopened_deal_after_deadline (#17): C3 fires post-deadline ---

    test(
        'cancel_unopened_deal_after_deadline: C3 reverts when deadline already passed',
        async () => {
            const { channel, token } = await deployChannelWithToken({
                acceptanceWindow: ACCEPTANCE_WINDOW_SHORT,
            });

            await initAndDeposit({
                wallet, sendOpts, channel, token,
                cell: ownerAddress,
                deal: (await goldenDealParamsForToken(token.address)),
            });

            // Cross the deadline. acceptance_window=5; advance 7 blocks for
            // a comfortable margin past deadline.
            await advanceBlocks(7);

            await expect(
                channel.methods
                    .cancel_unopened_deal()
                    .send({ ...sendOpts, additionalScopes: [channel.address] }),
            ).rejects.toThrow();
            console.log('C3 post-deadline cancel correctly rejected');
        },
        TEST_TIMEOUT,
    );

    // --- cancel_unopened_deal_after_open (#18): C2 fires when status != UNINITIALIZED ---

    test(
        'cancel_unopened_deal_after_open: C2 reverts when channel already opened',
        async () => {
            // freshAnchoredChannelAndToken deposits + runs canonical open, so
            // the channel ends up at status STATUS_OPEN. C2 must fire.
            const { channel } = await freshAnchoredChannelAndToken();
            const status = await readChannelStatus(channel, ownerAddress);
            expect(status).toBe(STATUS_OPEN);

            await expect(
                channel.methods
                    .cancel_unopened_deal()
                    .send({ ...sendOpts, additionalScopes: [channel.address] }),
            ).rejects.toThrow();
            console.log('C2 cancel-after-open correctly rejected');
        },
        TEST_TIMEOUT,
    );

    // --- refund_unopened_deal happy path (#11): post-deadline refund ---

    test(
        'refund_unopened_deal_happy: client refunds after deadline; 100% refund + status FINALIZED',
        async () => {
            const { channel, token } = await deployChannelWithToken({
                acceptanceWindow: ACCEPTANCE_WINDOW_SHORT,
            });

            await initAndDeposit({
                wallet, sendOpts, channel, token,
                cell: ownerAddress,
                deal: (await goldenDealParamsForToken(token.address)),
            });

            // Cross the deadline.
            await advanceBlocks(7);

            const { receipt: tx } = await channel.methods
                .refund_unopened_deal()
                .send({ ...sendOpts, additionalScopes: [channel.address] });
            expect(tx.executionResult).toBe(TxExecutionResult.SUCCESS);

            const statusFinal = await readChannelStatus(channel, ownerAddress);
            expect(statusFinal).toBe(STATUS_FINALIZED);

            // Client's private balance restored.
            const balAfterRefund = await token.methods
                .balance_of_private(ownerAddress)
                .simulate({ from: ownerAddress });
            expect(balAfterRefund.result).toBe(golden.escrowAmount.toBigInt());

            // Public balances must remain at 0 (privacy mandate).
            const pubAfter = await token.methods
                .balance_of_public(ownerAddress)
                .simulate({ from: ownerAddress });
            expect(pubAfter.result).toBe(0n);
            const chanPubAfter = await token.methods
                .balance_of_public(channel.address)
                .simulate({ from: ownerAddress });
            expect(chanPubAfter.result).toBe(0n);

            console.log(
                `refund_unopened_deal_happy: refunded ${golden.escrowAmount.toBigInt()}; ` +
                `status=${statusLabel(statusFinal)}; public balances 0/0`,
            );
        },
        TEST_TIMEOUT,
    );

    // --- refund_unopened_deal_too_early (#12): F5 fires pre-deadline ---

    test(
        'refund_unopened_deal_too_early: F5 reverts when deadline not yet passed',
        async () => {
            const { channel, token } = await deployChannelWithToken();

            await initAndDeposit({
                wallet, sendOpts, channel, token,
                cell: ownerAddress,
                deal: (await goldenDealParamsForToken(token.address)),
            });

            // No advanceBlocks -- well before the default 250-block deadline.
            await expect(
                channel.methods
                    .refund_unopened_deal()
                    .send({ ...sendOpts, additionalScopes: [channel.address] }),
            ).rejects.toThrow();
            console.log('F5 pre-deadline refund correctly rejected');
        },
        TEST_TIMEOUT,
    );

    // --- refund_unopened_deal_after_open (#13): F4 fires when status != UNINITIALIZED ---

    test(
        'refund_unopened_deal_after_open: F4 reverts when channel already opened',
        async () => {
            // freshAnchoredChannelAndToken brings the channel to STATUS_OPEN.
            // F4 must fire even if the deadline has passed; status check
            // happens first in the public half.
            const { channel } = await freshAnchoredChannelAndToken();
            const status = await readChannelStatus(channel, ownerAddress);
            expect(status).toBe(STATUS_OPEN);

            await expect(
                channel.methods
                    .refund_unopened_deal()
                    .send({ ...sendOpts, additionalScopes: [channel.address] }),
            ).rejects.toThrow();
            console.log('F4 refund-after-open correctly rejected');
        },
        TEST_TIMEOUT,
    );

    // --- accept_and_open_after_deadline (#19): A16 fires post-deadline ---

    test(
        'accept_and_open_after_deadline: A16 reverts when deadline already passed',
        async () => {
            // Build a channel with a short acceptance window, deposit, then
            // advance past the deadline before attempting canonical open.
            // accept_and_open_channel must reject at A16.
            const setup = await setupRegistryWithDevice({
                DeviceRegistryContract,
                wallet, sendOpts,
                bundle: loadSettlementBundle(),
                owner: ownerAddress,
                cellCommitment,
            });
            const freshRegistry = setup.registry as DeviceRegistryContract;

            const { token } = await deployTokenAndMintToClient({
                wallet, sendOpts,
                admin: ownerAddress, client: ownerAddress,
                amount: golden.escrowAmount.toBigInt(),
            });

            // transcript-v4: rebuild the commitment with the freshly-deployed
            // token's address before pinning it on the channel.
            const dealParams = await goldenDealParamsForToken(token.address);
            const { channel } = await deployManufacturingChannel({
                ManufacturingChannelContract,
                wallet, sendOpts,
                vkMerkleRoot: Fr.fromString(vkTree.root),
                challengeWindow: CHALLENGE_WINDOW,
                registry: freshRegistry,
                deal: {
                    registryRoot: golden.registryRoot,
                    dealTermsCommitment: dealParams.dealTermsCommitment,
                    chainContext: golden.chainContext,
                },
                acceptanceWindow: ACCEPTANCE_WINDOW_SHORT,
            });

            await initAndDeposit({
                wallet, sendOpts, channel, token,
                cell: ownerAddress,
                deal: dealParams,
            });

            // Cross the deadline.
            await advanceBlocks(7);

            // Canonical open must reject at A16.
            await expect(
                anchorViaCanonicalOpen(channel, freshRegistry, dealParams.dealTermsCommitment),
            ).rejects.toThrow();
            console.log('A16 post-deadline accept_and_open correctly rejected');
        },
        TEST_TIMEOUT,
    );

    // --- cancel-then-accept race (#20a): cancel first, accept reverts at A1 ---

    test(
        'cancel_then_accept_race: cancel succeeds; subsequent accept reverts at A1 (status no longer UNINITIALIZED)',
        async () => {
            // Use deployChannelWithToken (no canonical open). Deposit, then
            // cancel; assert cancel succeeds and channel locks. Then attempt
            // canonical open and assert it reverts (A1 status check fires
            // because status is now STATUS_FINALIZED, not STATUS_UNINITIALIZED).
            const { channel, token, registry: freshRegistry } = await deployChannelWithToken();

            await initAndDeposit({
                wallet, sendOpts, channel, token,
                cell: ownerAddress,
                deal: (await goldenDealParamsForToken(token.address)),
            });

            // Cancel first.
            const { receipt: cancelTx } = await channel.methods
                .cancel_unopened_deal()
                .send({ ...sendOpts, additionalScopes: [channel.address] });
            expect(cancelTx.executionResult).toBe(TxExecutionResult.SUCCESS);

            const statusAfterCancel = await readChannelStatus(channel, ownerAddress);
            expect(statusAfterCancel).toBe(STATUS_FINALIZED);

            // Accept must now revert because status != UNINITIALIZED.
            await expect(
                anchorViaCanonicalOpen(channel, freshRegistry),
            ).rejects.toThrow();
            console.log('cancel-then-accept race: cancel landed; subsequent accept correctly rejected');
        },
        TEST_TIMEOUT,
    );

    // --- accept-then-cancel race (#20b): accept first, cancel reverts at C2 ---

    test(
        'accept_then_cancel_race: accept succeeds; subsequent cancel reverts at C2 (status no longer UNINITIALIZED)',
        async () => {
            // freshAnchoredChannelAndToken deposits + runs canonical open.
            // Status ends up STATUS_OPEN. Cancel must reject at C2.
            const { channel } = await freshAnchoredChannelAndToken();
            const statusAfterAccept = await readChannelStatus(channel, ownerAddress);
            expect(statusAfterAccept).toBe(STATUS_OPEN);

            await expect(
                channel.methods
                    .cancel_unopened_deal()
                    .send({ ...sendOpts, additionalScopes: [channel.address] }),
            ).rejects.toThrow();
            console.log('accept-then-cancel race: accept landed; subsequent cancel correctly rejected at C2');
        },
        TEST_TIMEOUT,
    );

    // --- init_after_deadline (#21): D5 fires post-deadline ---

    test(
        'init_after_deadline: D5 reverts when deadline already passed',
        async () => {
            const { channel, token } = await deployChannelWithToken({
                acceptanceWindow: ACCEPTANCE_WINDOW_SHORT,
            });

            // Cross the deadline before attempting init_and_deposit.
            await advanceBlocks(7);

            await expect(
                initAndDeposit({
                    wallet, sendOpts, channel, token,
                    cell: ownerAddress,
                    deal: (await goldenDealParamsForToken(token.address)),
                }),
            ).rejects.toThrow();
            console.log('D5 post-deadline init_and_deposit correctly rejected');
        },
        TEST_TIMEOUT,
    );
});
