import { describe, expect, it, vi } from 'vitest';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync, statSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
const fixture = vi.hoisted(() => ({ window: 7n, status: 2n, sends: 0 }));
vi.mock('@aztec-labs/aztec.js/node', () => ({ createAztecNodeClient: () => ({
    getTxReceipt: async (tx: any) => ({ txHash: tx, blockNumber: 41,
        isMined: () => true, hasExecutionSucceeded: () => true }),
}) }));
vi.mock('@aztec-labs/noir-contracts.js/Token', () => ({ TokenContract: { artifact: {} } }));
vi.mock('../../contract/artifacts/ManufacturingChannel.js', () => ({ ManufacturingChannelContract: {
    artifact: {}, at: async () => ({ methods: {
        close_channel: () => { fixture.sends++; throw Error('unexpected send'); },
        finalize: () => { fixture.sends++; throw Error('unexpected send'); },
    } }),
} }));
vi.mock('../../registry_contract/artifacts/DeviceRegistry.js', () => ({ DeviceRegistryContract: {
    artifact: {}, at: async () => ({}),
} }));
vi.mock('../../scripts/lib/utils.js', async importOriginal => {
    const original = await importOriginal<any>();
    return { ...original, createTestWallet: async () => ({ wallet: { stop: async () => {} }, address: {}, sendOpts: {} }),
        loadVkWhitelistTree: () => ({ leaves: [], vkCount: 0 }), assertSettlementVkSlot: () => {},
        receiptMetric: () => ({ action: 'close_channel_live' }) };
});
vi.mock('../../scripts/lib/settlement_actor.js', () => ({ parseSettlementActorRole: (role: string) => role,
    resolveSettlementActor: ({ role }: any) => ({ role, walletAlias: 'cell' }),
    assertSettlementActorAddress: () => {}, settlementActorMetricFields: () => ({}) }));
vi.mock('../../scripts/lib/contract_instance_checks.js', () => ({
    registerAndVerifyPublishedContractInstance: async () => ({ report: {} }),
    serializeContractInstanceReport: () => ({}) }));
vi.mock('../../scripts/lib/settlement_vk_preflight.js', () => ({ assertSettlementProofVkMatchesWhitelist: () => {} }));
vi.mock('../../scripts/lib/vk_whitelist_tree.js', () => ({ buildTree: async () => ({ layers: [] }),
    generateProof: () => ({ path: [] }) }));
vi.mock('../../scripts/lib/receipt_sync.js', () => ({ waitForReceiptSync: async () => {},
    stopWalletAfterReceiptSync: async (wallet: any) => wallet.stop() }));
vi.mock('../../scripts/lib/onchain_preflight.js', async importOriginal => {
    const original = await importOriginal<any>();
    const { Fr } = await import('@aztec-labs/aztec.js/fields');
    return { ...original, readOnchainChannelState: async () => ({ status: fixture.status, settledSequence: 2n,
        challengeWindow: fixture.window, finalReceiptHash: new Fr(10n), latestReceiptHash: new Fr(11n),
        clientAuthorizationKeyCommitment: new Fr(12n), sessionReceiptKeyCommitment: new Fr(13n), registryRoot: new Fr(14n) }) };
});
import { main, writeReadbackEffect } from '../../apps/client/distributed_client_close_finalize.js';
import { SETTLEMENT_RECEIPT_ONLY_PROOF_SCHEMA } from '../../scripts/lib/utils.js';
const word = (n: number) => `0x${n.toString(16).padStart(64, '0')}`;
describe('provider close readback execution', () => {
    it('executes with the provider OPEN manifest shape and rejects a wrong window', async () => {
        const dir = mkdtempSync(join(tmpdir(), 'r4-provider-readback-'));
        try {
            const manifestPath = join(dir, 'manifest.open.json'), proofPath = join(dir, 'cosig-2.json');
            const out = join(dir, 'readback.json'), tx = word(99);
            const manifest = { schema_version: 'distributed_deployment_manifest_v1', status: 'OPEN_ACCEPTED',
                run: { run_id: 'run', deal_id_hex: word(7) }, parties: { cell_address: word(8), client_address: word(9) },
                deployed: { registry_address: word(1), channel_address: word(2), token_address: word(3), channel_instance_hex: 'aa' },
                deal_terms: { rules_cid: '01', escrow_amount: '03e8', max_transitions: '64', deal_terms_commitment: word(6) } };
            const proof = { schema_version: SETTLEMENT_RECEIPT_ONLY_PROOF_SCHEMA,
                publicInputs: [word(10), word(7), word(2), word(11), word(12), word(13)], metadata: { receiptHash: word(10) } };
            writeFileSync(manifestPath, JSON.stringify(manifest)); writeFileSync(proofPath, JSON.stringify(proof));
            const args = ['--manifest', manifestPath, '--proof', proofPath, '--out', out, '--actor-role', 'cell',
                '--close-only', '--readback-close', '--continue-close-pending', '--expected-close-tx-hash', tx, '--challenge-window', '7'];
            fixture.window = 7n; fixture.status = 2n; fixture.sends = 0;
            await main(args);
            const result = JSON.parse(readFileSync(out, 'utf8'));
            expect(result.status).toBe('CLOSE_PENDING');
            expect(result.settlement.readback.challenge_window).toBe('7');
            expect(result.settlement.close_tx_hash).toBe(tx);
            expect(fixture.sends).toBe(0);
            expect(JSON.parse(readFileSync(manifestPath, 'utf8'))).toEqual(manifest);
            fixture.window = 8n;
            await expect(main(args)).rejects.toThrow('readback challenge window does not match agreed terms');
            expect(fixture.sends).toBe(0);
        } finally { rmSync(dir, { recursive: true, force: true }); }
    });
    it('executes a finalized-state readback without sending and rejects wrong state', async () => {
        const dir = mkdtempSync(join(tmpdir(), 'r4-finalize-readback-'));
        try {
            const manifestPath = join(dir, 'manifest.open.json'), out = join(dir, 'finalize.json'), tx = word(99);
            const manifest = { schema_version: 'distributed_deployment_manifest_v1', status: 'OPEN_ACCEPTED',
                run: { run_id: 'run', deal_id_hex: word(7) }, parties: { cell_address: word(8), client_address: word(9) },
                deployed: { registry_address: word(1), channel_address: word(2), token_address: word(3), channel_instance_hex: 'aa' },
                deal_terms: { rules_cid: '01', escrow_amount: '03e8', max_transitions: '64', deal_terms_commitment: word(6) } };
            writeFileSync(manifestPath, JSON.stringify(manifest));
            const args = ['--manifest', manifestPath, '--out', out, '--actor-role', 'cell', '--finalize-only',
                '--readback-finalize', '--expected-finalize-tx-hash', tx, '--expected-finalize-sequence', '2',
                '--expected-finalize-hash', word(10), '--expected-finalize-anchor', word(11), '--expected-finalize-window', '7'];
            fixture.status = 4n; fixture.window = 7n; fixture.sends = 0;
            await main(args);
            const result = JSON.parse(readFileSync(out, 'utf8'));
            expect(result.status).toBe('FINALIZED');
            expect(result.settlement.finalize_tx_hash).toBe(tx);
            expect(result.settlement.readback.final_receipt_hash).toBe(word(10));
            expect(fixture.sends).toBe(0);
            expect(JSON.parse(readFileSync(manifestPath, 'utf8'))).toEqual(manifest);
            fixture.status = 2n;
            await expect(main(args)).rejects.toThrow();
            expect(fixture.sends).toBe(0);
        } finally { fixture.status = 2n; rmSync(dir, { recursive: true, force: true }); }
    });
    it('recovers from interrupted publication with the same PID', () => {
        const dir = mkdtempSync(join(tmpdir(), 'r4-readback-publish-'));
        try {
            const out = join(dir, 'readback.json');
            expect(() => writeReadbackEffect(out, { value: 1 }, () => { throw Error('interrupted'); })).toThrow('interrupted');
            expect(readdirSync(dir)).toEqual([]);
            writeFileSync(`${out}.${process.pid}.${'00'.repeat(16)}.tmp`, 'stale');
            writeReadbackEffect(out, { value: 2 });
            expect(JSON.parse(readFileSync(out, 'utf8'))).toEqual({ value: 2 });
        } finally { rmSync(dir, { recursive: true, force: true }); }
    });
    it('keeps the permissions a direct write would have produced (Sol R4 recheck P2)', () => {
        const dir = mkdtempSync(join(tmpdir(), 'r4-publish-mode-'));
        const previous = process.umask(0o022);
        try {
            const fresh = join(dir, 'fresh.json'), existing = join(dir, 'existing.json');
            writeReadbackEffect(fresh, { value: 1 });
            expect(statSync(fresh).mode & 0o777).toBe(0o644);
            writeFileSync(existing, '{}'); chmodSync(existing, 0o640);
            writeReadbackEffect(existing, { value: 2 });
            expect(statSync(existing).mode & 0o777).toBe(0o640);
            expect(JSON.parse(readFileSync(existing, 'utf8'))).toEqual({ value: 2 });
        } finally { process.umask(previous); rmSync(dir, { recursive: true, force: true }); }
    });
});
