import { describe, expect, it, vi } from 'vitest';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
const fake = vi.hoisted(() => {
    class Field {
        value: bigint;
        constructor(value: bigint | number) { this.value = BigInt(value); }
        static fromString(value: string) { return new Field(BigInt(value)); }
        toBigInt() { return this.value; }
        toString() { return this.value.toString(); }
    }
    const wallet = { registerSender: vi.fn(async () => {}), stop: vi.fn(async () => {}),
        pxe: {sync: vi.fn(async () => { throw new Error('simulated PXE sync failure'); })} };
    const state = { status: 2n, currentBlock: 10n, acceptanceDeadlineBlock: 100n,
        finalReceiptHash: new Field(2), latestReceiptHash: new Field(1), registryRoot: new Field(3),
        vkMerkleRoot: new Field(4), dealTermsCommitment: new Field(5) };
    const hash = `0x${'ab'.repeat(32)}`;
    return { Field, wallet, state, hash, open: vi.fn(async () => ({txHash: hash, txMetric: {tx_hash: hash}})),
        release: vi.fn(async () => ({txHash: hash, txMetric: {tx_hash: hash}})) };
});
vi.mock('@aztec-labs/aztec.js/fields', () => ({Fr: fake.Field}));
vi.mock('@aztec-labs/aztec.js/addresses', () => ({AztecAddress: {fromStringUnsafe: (s: string) => ({toString: () => s})}}));
vi.mock('@aztec-labs/aztec.js/node', () => ({createAztecNodeClient: () => ({})}));
vi.mock('../../contract/artifacts/ManufacturingChannel.js', () => ({ManufacturingChannelContract: {artifact:{}, at: async () => ({address:'channel'})}}));
vi.mock('../../registry_contract/artifacts/DeviceRegistry.js', () => ({DeviceRegistryContract: {artifact:{}, at: async () => ({})}}));
vi.mock('../../scripts/lib/utils.js', () => ({VK_LEAF_ACCEPT_AND_OPEN: 1, VK_LEAF_TERMINAL_RELEASE: 2,
    createTestWallet: async () => ({wallet:fake.wallet, sendOpts:{from:'cell'}}),
    runCanonicalOpen: fake.open, runTerminalReleaseBatch: fake.release}));
vi.mock('../../scripts/lib/contract_instance_checks.js', () => ({
    registerAndVerifyPublishedContractInstance: async () => ({report:{}}), serializeContractInstanceReport: () => ({})}));
vi.mock('../../scripts/lib/onchain_preflight.js', () => ({
    assertPreOpenOnchainPins: () => {}, assertTerminalReleaseBeforeFinalizationPreflight: () => {},
    assertTerminalReleasePreflight: () => {}, readOnchainChannelState: async () => fake.state,
    computeAcceptanceBudget: () => ({remainingBlocks: 90n, requiredBlocks: 1n}),
    frHex: (f: {toBigInt: () => bigint}) => `0x${f.toBigInt().toString(16).padStart(64,'0')}`}));
vi.mock('../../scripts/lib/vk_whitelist_tree.js', () => ({buildTree: async () => ({layers:[]}), generateProof: () => ({path:[]})}));
vi.mock('../../scripts/lib/tx_measurement.js', () => ({txMeasurementFromEnv: () => ({}), sendWithTxMeasurement: () => { throw new Error('unexpected send path'); }}));
vi.mock('../../scripts/lib/receipt_sync.js', () => ({waitForReceiptSync: () => { throw new Error('unexpected post-send sync'); }}));
import {main as acceptOpen} from '../../apps/cell/distributed_cell_accept_open.js';
import {main as release} from '../../apps/cell/distributed_cell_terminal_release.js';
const word = `0x${'0'.repeat(63)}1`;
function put(dir: string, name: string, obj: unknown) { const path=join(dir,name); writeFileSync(path, JSON.stringify(obj)); return path; }
function fixture(dir: string) {
    const manifest = put(dir, 'manifest.json', {schema_version:'distributed_deployment_manifest_v1',status:'OPEN_ACCEPTED',
        deployed:{registry_address:word,channel_address:word,channel_instance_hex:'01'},
        parties:{client_address:word,cell_address:word}, deal_terms:{deal_terms_commitment:word},
        availability:{availability_epoch_snapshot:word,cell_commitment:word}});
    const privateState=put(dir,'private.json',{wallet_alias:'cell'});
    const whitelist=put(dir,'vk.json',{leaves:[word],vkCount:1,root:word});
    return {manifest,privateState,whitelist};
}
describe('receipt-derived provider effects', () => {
    it('writes open effect after successful send even if a PXE sync would throw', async () => {
        const dir=mkdtempSync(join(tmpdir(),'r4-open-'));
        try {
            const {manifest,privateState,whitelist}=fixture(dir);
            const proof=put(dir,'proof.json',{schema_version:'live_accept_and_open_proof_v0', publicInputsHash:word,
                metadata:{availabilityEpochSnapshot:word,cellCommitment:word,dealTermsCommitment:word}});
            const out=join(dir,'open.json');
            await acceptOpen(['--manifest',manifest,'--private-state',privateState,'--proof',proof,'--vk-whitelist',whitelist,'--out',out]);
            expect(JSON.parse(readFileSync(out,'utf8')).open.open_tx_hash).toBe(fake.hash);
            expect(fake.open).toHaveBeenCalledTimes(1);
            expect(fake.wallet.pxe.sync).not.toHaveBeenCalled();
        } finally { rmSync(dir,{recursive:true,force:true}); }
    });
    it('writes release and private availability after successful send even if a PXE sync would throw', async () => {
        const dir=mkdtempSync(join(tmpdir(),'r4-release-'));
        try {
            const {manifest,privateState,whitelist}=fixture(dir);
            const proof=put(dir,'proof.json',{schema_version:'live_terminal_release_proof_v1',metadata:{},publicInputs:[]});
            const out=join(dir,'release.json');
            await release(['--manifest',manifest,'--private-state',privateState,'--proof',proof,'--vk-whitelist',whitelist,'--out',out,'--ticket-randomness','1','--before-finalization']);
            expect(JSON.parse(readFileSync(out,'utf8')).release.terminal_release_batch_tx_hash).toBe(fake.hash);
            expect(JSON.parse(readFileSync(privateState,'utf8')).last_terminal_release_batch_tx_hash).toBe(fake.hash);
            expect(fake.release).toHaveBeenCalledTimes(1);
            expect(fake.wallet.pxe.sync).not.toHaveBeenCalled();
        } finally { rmSync(dir,{recursive:true,force:true}); }
    });
});
